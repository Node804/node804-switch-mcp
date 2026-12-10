"""SSH transport built on Netmiko (read-only ``show``-style commands).

Used for switches without one of our own drivers (``netmiko:<device_type>``)
and, when a human opts in (per-switch ``ssh_engine: netmiko`` or
``SWITCH_SSH_ENGINE=netmiko``), for ours too.

Netmiko handles the session (login banners, paging, prompts, escape codes)
for 175+ device types. This wrapper adds what Netmiko does not do by default:

* **Host keys: the same policy as the native transport**
  (``SWITCH_SSH_HOST_KEY_POLICY``): ``tofu`` saves an unknown key to our
  known_hosts and rejects a changed one; ``strict`` only accepts known keys;
  ``insecure`` accepts anything and saves nothing. Netmiko's own default
  accepts unknown keys and never records them.
* **Command errors** (``% Invalid input`` and friends) become
  :attr:`CommandResult.error` instead of being returned as output.
* **Timeouts** use ``SWITCH_API_TIMEOUT`` per command (Netmiko's default is 10 s;
  some reads, e.g. a full ProCurve event log, take longer).
* **No configuration writes during login.** Netmiko's FortiGate session turns
  paging off by changing the global console setting (``config system console``
  / ``set output standard``) and changes it back at logout. That is a config
  change, so FortiGates connect through :func:`read_only_class`: when the console
  is not already ``standard`` the session is refused with instructions instead.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any, Final

from .._redact import redact_exception
from .base import CommandResult, OutputFormat, Transport, TransportError
from .ssh import HOST_KEY_POLICIES, default_known_hosts_path

GENERIC_ERROR_RE: Final = re.compile(
    r"(?im)^\s*(%\s*(Invalid|Unknown|Incomplete|Ambiguous|Unrecognized|Error)\b.*|"
    r"Invalid input.*|Unrecognized command.*|Unknown command.*|Error:.*|"
    r"\^$)"
)


FORTINET_CONSOLE_MSG: Final = (
    "FortiGate console output is 'more' (paged). Netmiko would change it to "
    "'standard' for the session, which writes the configuration; this server is "
    "read-only and will not. Set it once on the FortiGate: 'config system console' / "
    "'set output standard' / 'end' (under 'config global' with VDOMs)."
)


class ReadOnlyRefusal(Exception):
    """A Netmiko session would have to change configuration to proceed."""


def read_only_class(device_type: str) -> type[Any] | None:
    """A Netmiko connection class that never writes configuration, for device
    types whose stock Netmiko session would (None = the stock class is fine)."""
    if not device_type.startswith("fortinet"):
        return None
    from netmiko.fortinet.fortinet_ssh import FortinetSSH

    class ReadOnlyFortinetSSH(FortinetSSH):
        def disable_paging(self, *_a: Any, **_k: Any) -> str:
            if self._output_mode != "standard":
                # Raised during login, so no caller holds this connection: close it.
                with suppress(Exception):
                    self.disconnect()
                raise ReadOnlyRefusal(FORTINET_CONSOLE_MSG)
            return ""

        def cleanup(self, command: str = "exit") -> None:
            # Nothing was changed at login, so there is nothing to restore.
            self._original_output_mode = "standard"
            super().cleanup(command=command)

    return ReadOnlyFortinetSSH


class NetmikoTransport(Transport):
    """One Netmiko session per :meth:`run` call; disconnected afterwards."""

    name = "netmiko"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        device_type: str,
        port: int = 22,
        timeout: float = 30.0,
        secret: str | None = None,
        error_re: re.Pattern[str] | None = None,
        host_key_policy: str | None = None,
        known_hosts: Path | None = None,
        connect: Callable[..., Any] | None = None,
    ) -> None:
        self.host, self.port = host, port
        self.device_type = device_type
        self._username, self._password, self._secret = username, password, secret
        self.timeout = timeout
        self.error_re = error_re or GENERIC_ERROR_RE
        policy = (host_key_policy or os.environ.get("SWITCH_SSH_HOST_KEY_POLICY", "tofu")).lower()
        self.host_key_policy = policy if policy in HOST_KEY_POLICIES else "tofu"
        self.known_hosts = known_hosts or default_known_hosts_path()
        self._connect_fn = connect  # tests inject a fake ConnectHandler

    def _params(self) -> dict[str, Any]:
        params: dict[str, Any] = {
            "device_type": self.device_type,
            "host": self.host,
            "port": self.port,
            "username": self._username,
            "password": self._password,
            "use_keys": False,
            "allow_agent": False,
            "conn_timeout": self.timeout,
            "auth_timeout": self.timeout,
            "banner_timeout": self.timeout,
            "read_timeout_override": self.timeout,
        }
        if self._secret:
            params["secret"] = self._secret
        if self.host_key_policy == "insecure":
            params["ssh_strict"] = False
        else:
            params["ssh_strict"] = self.host_key_policy == "strict"
            params["alt_host_keys"] = True
            params["alt_key_file"] = str(self.known_hosts)
        return params

    def _connect(self) -> Any:
        if self._connect_fn is not None:
            factory = self._connect_fn
        else:
            from netmiko import ConnectHandler  # local import: slow to import

            factory = read_only_class(self.device_type) or ConnectHandler
        try:
            conn = factory(**self._params())
        except Exception as err:  # netmiko wraps paramiko errors in several types
            raise _as_transport_error(err, self.host, self.known_hosts) from err
        if self.host_key_policy == "tofu":
            self._save_host_keys(conn)
        return conn

    def _save_host_keys(self, conn: Any) -> None:
        client = getattr(conn, "remote_conn_pre", None)
        if client is None or not hasattr(client, "save_host_keys"):
            return
        try:
            self.known_hosts.parent.mkdir(parents=True, exist_ok=True)
            client.save_host_keys(str(self.known_hosts))
        except OSError as err:
            print(
                f"[switch-mcp] WARNING: could not save known_hosts: {redact_exception(err)}",
                file=sys.stderr,
            )

    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        if not commands:
            return []
        conn = self._connect()
        try:
            results: list[CommandResult] = []
            for cmd in commands:
                if cmd.startswith("GET /"):
                    results.append(
                        CommandResult(
                            command=cmd,
                            error="REST-only request; this switch's CLI goes over Netmiko.",
                        )
                    )
                    continue
                try:
                    raw = self._send(conn, cmd)
                except Exception as err:
                    raise TransportError(
                        f"Netmiko command '{cmd}' failed on {self.host}: {redact_exception(err)}"
                    ) from err
                results.append(self._to_result(cmd, str(raw)))
            return results
        finally:
            with suppress(Exception):  # best effort; the TCP session ends either way
                conn.disconnect()

    def _send(self, conn: Any, cmd: str) -> Any:
        """send_command, retried once without echo verification if the echo is
        missed: ArubaOS-Switch redraws the line around typed input (cursor
        positioning), which intermittently hides the echo from Netmiko. The retry
        waits for the prompt instead, as the native transport does."""
        kwargs = {"read_timeout": self.timeout, "strip_prompt": True, "strip_command": True}
        try:
            return conn.send_command(cmd, **kwargs)
        except Exception as err:
            if "echo was not detected" not in str(err).lower():
                raise
            return conn.send_command(cmd, cmd_verify=False, **kwargs)

    def _to_result(self, command: str, text: str) -> CommandResult:
        text = text.strip("\n")
        m = self.error_re.search(text)
        if m and len(text.strip().splitlines()) <= 6:
            return CommandResult(command=command, output=text, error=m.group(0).strip())
        return CommandResult(command=command, output=text)


def _as_transport_error(err: Exception, host: str, known_hosts: Path) -> TransportError:
    if isinstance(err, ReadOnlyRefusal):
        return TransportError(f"{host}: {err}")
    msg = redact_exception(err)
    low = msg.lower()
    name = type(err).__name__.lower()
    if "badhostkey" in name or "does not match" in low or "host key for server" in low:
        return TransportError(
            f"SSH host key for {host} has CHANGED — refusing to connect. If the switch was "
            f"legitimately replaced, remove its entry from {known_hosts}."
        )
    if "not found in known_hosts" in low:
        return TransportError(
            f"SSH host key for {host} is unknown and the policy is 'strict'. Connect once "
            "with SWITCH_SSH_HOST_KEY_POLICY=tofu (e.g. 'node804-switch-setup test')."
        )
    if "authentication" in name or "authentication" in low:
        return TransportError(f"SSH authentication failed for {host}")
    if "timeout" in name or "timed out" in low or "unable to connect" in low:
        return TransportError(f"SSH unreachable or timed out at {host}: {msg}")
    return TransportError(f"Netmiko session to {host} failed: {msg}")


__all__ = ["GENERIC_ERROR_RE", "NetmikoTransport"]
