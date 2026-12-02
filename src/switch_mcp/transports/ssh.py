"""Interactive SSH CLI transport (paramiko).

Used when a switch has no API (or the API is disabled), or when explicitly
configured. It opens one shell per batch, disables paging, runs each command,
and cuts the output between the echoed command and the next prompt.

Everything OS-specific — the prompt regex, the paging-off command, the
"--More--" marker, how a CLI error looks — comes from the driver's
:class:`CliProfile`, so this transport works for any switch OS.

Host-key policy (``SWITCH_SSH_HOST_KEY_POLICY``):

* ``tofu`` (default) — trust on first use: an unknown key is accepted and
  saved to the known_hosts file; a *changed* key is always rejected.
* ``strict`` — only keys already in known_hosts (or the system file).
* ``insecure`` — accept anything, save nothing. Lab use only; warns.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from .._redact import redact_exception
from .base import CommandResult, OutputFormat, Transport, TransportError

# ESC E (next line) becomes a newline; other CSI / charset / single-char escapes
# and CRs are dropped. ArubaOS-Switch draws its screen with these.
_ANSI_NEWLINE_RE: Final = re.compile(r"\x1bE")
_ANSI_RE: Final = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]|\x1b[=>78DM]|\r")
HOST_KEY_POLICIES: Final = ("tofu", "strict", "insecure")

# paramiko logs every connect/auth at INFO; one per tool call is noise.
for _noisy in ("paramiko", "httpx", "httpcore"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)


@dataclass(frozen=True)
class CliProfile:
    """OS-specific facts the SSH transport needs. Supplied by the driver."""

    prompt_re: re.Pattern[str] = re.compile(r"(?m)^[\w.\-()/:@]+[#>]\s*$")
    """Matches the CLI prompt as the LAST line of the buffer."""
    privileged_suffix: str = "#"
    enable_command: str = "enable"
    setup_commands: tuple[str, ...] = ("terminal length 0",)
    pager_re: re.Pattern[str] = re.compile(r"--More--|<--- More --->", re.IGNORECASE)
    error_re: re.Pattern[str] = re.compile(
        r"(?m)^\s*% ?(Invalid|Unknown|Incomplete|Ambiguous|Error).*$"
    )
    continue_re: re.Pattern[str] | None = None
    """Login banner that waits for a keypress (e.g. "Press any key to continue")."""
    require_privileged: bool = True
    """False = run at whatever level the account logs in at (no 'enable')."""
    extra: dict[str, Any] = field(default_factory=dict)


def _load_host_keys_tolerant(store: Any, path: Path) -> int:
    """Add every valid entry of a known_hosts file to ``store``; skip bad lines."""
    from paramiko.hostkeys import HostKeyEntry

    added = 0
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    for lineno, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            entry = HostKeyEntry.from_line(line, lineno)
        except Exception:
            continue
        if entry is None:
            continue
        for host in entry.hostnames:
            store.add(host, entry.key.get_name(), entry.key)
            added += 1
    return added


def default_known_hosts_path() -> Path:
    raw = os.environ.get("SWITCH_SSH_KNOWN_HOSTS", "").strip()
    if raw:
        return Path(raw)
    return Path.home() / ".config" / "switch-mcp" / "known_hosts"


class SshTransport(Transport):
    """One SSH shell per :meth:`run` call; closed afterwards."""

    name = "ssh"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        profile: CliProfile,
        port: int = 22,
        enable_secret: str | None = None,
        timeout: float = 30.0,
        host_key_policy: str | None = None,
        known_hosts: Path | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self._password = password
        self._enable_secret = enable_secret
        self.profile = profile
        self.timeout = timeout
        policy = (host_key_policy or os.environ.get("SWITCH_SSH_HOST_KEY_POLICY", "tofu")).lower()
        if policy not in HOST_KEY_POLICIES:
            print(
                f"[switch-mcp] WARNING: unknown SWITCH_SSH_HOST_KEY_POLICY '{policy}', using 'tofu'",
                file=sys.stderr,
            )
            policy = "tofu"
        self.host_key_policy = policy
        self.known_hosts = known_hosts or default_known_hosts_path()

    # -- connection ---------------------------------------------------------

    def _connect(self) -> Any:
        import paramiko  # local import: keeps server start fast when SSH is unused

        client = paramiko.SSHClient()
        # Load line-by-line: paramiko aborts the whole file on one malformed
        # entry (e.g. a truncated key in ~/.ssh/known_hosts).
        _load_host_keys_tolerant(client._system_host_keys, Path.home() / ".ssh" / "known_hosts")
        _load_host_keys_tolerant(client.get_host_keys(), self.known_hosts)
        if self.host_key_policy == "strict":
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        elif self.host_key_policy == "insecure":
            client.set_missing_host_key_policy(paramiko.WarningPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            client.connect(
                self.host,
                port=self.port,
                username=self.username,
                password=self._password,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.BadHostKeyException as err:
            client.close()
            raise TransportError(
                f"SSH host key for {self.host} has CHANGED — refusing to connect. If the "
                f"switch was legitimately replaced, remove its entry from {self.known_hosts}."
            ) from err
        except paramiko.AuthenticationException as err:
            client.close()
            raise TransportError(f"SSH authentication failed for {self.host}") from err
        except paramiko.SSHException as err:
            client.close()
            msg = redact_exception(err)
            if "not found in known_hosts" in msg:
                msg = (
                    f"SSH host key for {self.host} is unknown and the policy is 'strict'. "
                    "Run the setup wizard's 'trust' command or add it to known_hosts."
                )
            raise TransportError(f"SSH error: {msg}") from err
        except (TimeoutError, OSError) as err:
            client.close()
            raise TransportError(
                f"SSH unreachable at {self.host}:{self.port}: {redact_exception(err)}"
            ) from err

        if self.host_key_policy == "tofu":
            try:
                self.known_hosts.parent.mkdir(parents=True, exist_ok=True)
                client.save_host_keys(str(self.known_hosts))
            except OSError as err:
                print(
                    f"[switch-mcp] WARNING: could not save known_hosts: {redact_exception(err)}",
                    file=sys.stderr,
                )
        return client

    # -- shell I/O ----------------------------------------------------------

    def _read_until_prompt(self, chan: Any, *, deadline: float) -> str:
        buf = ""
        while True:
            if chan.recv_ready():
                chunk = chan.recv(65535).decode("utf-8", errors="replace")
                buf += _ANSI_RE.sub("", _ANSI_NEWLINE_RE.sub("\n", chunk))
                cont = self.profile.continue_re
                if cont is not None and cont.search(buf[-200:]):
                    chan.send(" ")
                    buf = cont.sub("", buf)
                    continue
                if self.profile.pager_re.search(buf[-200:]):
                    # Paging could not be disabled; page through and strip the marker.
                    buf = self.profile.pager_re.sub("", buf)
                    chan.send(" ")
                    continue
                tail = buf.rstrip("\n").rsplit("\n", 1)[-1]
                if self.profile.prompt_re.search(tail):
                    return buf
                if re.search(r"(?i)password:\s*$", tail):
                    return buf
            elif chan.exit_status_ready() or chan.closed:
                raise TransportError("SSH session closed by the switch")
            else:
                if time.monotonic() > deadline:
                    raise TransportError(f"SSH command timed out after {self.timeout:.0f}s")
                time.sleep(0.05)

    def _send(self, chan: Any, line: str) -> str:
        chan.send(line + "\n")
        return self._read_until_prompt(chan, deadline=time.monotonic() + self.timeout)

    def _ensure_privileged(self, chan: Any, banner: str) -> None:
        tail = banner.rstrip().rsplit("\n", 1)[-1].rstrip()
        if tail.endswith(self.profile.privileged_suffix):
            return
        out = self._send(chan, self.profile.enable_command)
        if re.search(r"(?i)password:\s*$", out.rstrip("\n").rsplit("\n", 1)[-1]):
            out = self._send(chan, self._enable_secret or self._password)
        tail = out.rstrip().rsplit("\n", 1)[-1].rstrip()
        if not tail.endswith(self.profile.privileged_suffix):
            raise TransportError(
                "Could not enter privileged EXEC mode over SSH (check the user's privilege "
                "level or set an enable secret)."
            )

    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        if not commands:
            return []
        client = self._connect()
        try:
            chan = client.invoke_shell(width=511, height=1000)
            chan.settimeout(self.timeout)
            banner = self._read_until_prompt(chan, deadline=time.monotonic() + self.timeout)
            self._ensure_privileged(chan, banner)
            for setup in self.profile.setup_commands:
                self._send(chan, setup)
            results: list[CommandResult] = []
            for cmd in commands:
                if cmd.startswith("GET /"):
                    results.append(
                        CommandResult(
                            command=cmd,
                            error="REST-only request; this switch is set to transport 'ssh'. "
                            "Use transport 'rest' or 'auto' for structured tools.",
                        )
                    )
                    continue
                raw = self._send(chan, cmd)
                results.append(self._to_result(cmd, raw))
            return results
        except TransportError:
            raise
        except Exception as err:
            raise TransportError(f"SSH session error: {redact_exception(err)}") from err
        finally:
            client.close()

    def _to_result(self, command: str, raw: str) -> CommandResult:
        lines = raw.split("\n")
        # Drop the echoed command (first line containing it) and the trailing prompt.
        if lines and command.strip() in lines[0]:
            lines = lines[1:]
        if lines and self.profile.prompt_re.search(lines[-1]):
            lines = lines[:-1]
        text = "\n".join(lines).strip("\n")
        m = self.profile.error_re.search(text)
        if m and len(text.strip().splitlines()) <= 6:
            return CommandResult(command=command, output=text, error=m.group(0).strip())
        return CommandResult(command=command, output=text)


__all__ = ["HOST_KEY_POLICIES", "CliProfile", "SshTransport", "default_known_hosts_path"]
