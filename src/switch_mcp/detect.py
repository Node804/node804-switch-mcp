"""Identify a switch's OS over SSH: Netmiko's SSHDetect, then our own
``show version`` signatures for OSes it misses (e.g. FSOS 3.x).

Used by ``node804-switch-setup add`` (platform ``auto``, the default) and by the
server for a switch whose configured platform is ``auto``.
"""

from __future__ import annotations

import contextlib
import os
import re
from pathlib import Path
from typing import Any

from .transports.netmiko_ssh import _as_transport_error
from .transports.ssh import HOST_KEY_POLICIES, default_known_hosts_path


def _host_key_params(policy: str, known_hosts: Path) -> dict[str, Any]:
    """The same host-key handling as the SSH transports: tofu (default) accepts and
    records an unknown key but refuses a changed one; strict only known keys."""
    if policy == "insecure":
        return {"ssh_strict": False}
    return {
        "ssh_strict": policy == "strict",
        "alt_host_keys": True,
        "alt_key_file": str(known_hosts),
    }


def detect_device_type(
    host: str,
    port: int,
    logins: list[tuple[str, str]],
    *,
    host_key_policy: str | None = None,
    known_hosts: Path | None = None,
) -> tuple[str | None, str]:
    """Netmiko SSHDetect with each candidate login until one authenticates.
    Returns (best device_type or None, message).

    Host keys follow ``SWITCH_SSH_HOST_KEY_POLICY`` like every SSH session here:
    a changed key (or an unknown one under ``strict``) stops detection before any
    password is sent."""
    from netmiko import SSHDetect
    from netmiko.exceptions import NetmikoAuthenticationException

    policy = (host_key_policy or os.environ.get("SWITCH_SSH_HOST_KEY_POLICY", "tofu")).lower()
    policy = policy if policy in HOST_KEY_POLICIES else "tofu"
    kh = known_hosts or default_known_hosts_path()
    last = "no login to try"
    for username, password in logins:
        try:
            guesser = SSHDetect(
                device_type="autodetect",
                host=host,
                port=port,
                username=username,
                password=password,
                use_keys=False,
                allow_agent=False,
                **_host_key_params(policy, kh),
            )
        except NetmikoAuthenticationException:
            last = f"login as '{username}' failed"
            continue
        except Exception as err:
            return None, _as_transport_error(err, host, kh).message
        if policy == "tofu":
            _save_host_keys(guesser, kh)
        try:
            best = guesser.autodetect()
            matches = ", ".join(
                f"{dt} ({score})" for dt, score in guesser.potential_matches.items()
            )
            note = f"logged in as '{username}'; Netmiko candidates: {matches or 'none'}"
            if not best:
                # Netmiko has no signature for some OSes we support (its FSOS check
                # misses the S5850C); try ours on the same session.
                best = our_signature(guesser)
                if best:
                    note += f"; matched our own signature for '{best}'"
        finally:
            with contextlib.suppress(Exception):
                guesser.connection.disconnect()
        return best, note
    return None, last


def _save_host_keys(guesser: Any, known_hosts: Path) -> None:
    client = getattr(getattr(guesser, "connection", None), "remote_conn_pre", None)
    if client is None or not hasattr(client, "save_host_keys"):
        return
    with contextlib.suppress(OSError):
        known_hosts.parent.mkdir(parents=True, exist_ok=True)
        client.save_host_keys(str(known_hosts))


# 'show version' banners of OSes we have drivers for, mapped to a Netmiko name
# that resolves to that driver. Used only when Netmiko's own detection finds nothing.
OUR_SIGNATURES: tuple[tuple[str, str], ...] = (
    # FSOS 3.0 "Fiberstore Software,", 3.3 "FSOS Software,", older "FS Software,"
    (r"(?im)^\s*(FS|FSOS|Fiberstore) Software,", "fiberstore_fsosv2"),
    (r"(?im)ArubaOS-CX|\bAOS-CX\b", "aruba_aoscx"),
    (r"(?im)Image stamp:.*\n.*\n\s*[A-Z]{1,2}\.1[56]\.\d\d", "hp_procurve"),
)


def our_signature(guesser: object) -> str | None:
    # SSHDetect closes its session when autodetect() finishes; its own command
    # wrapper reopens it (the session's send_command would hit a closed socket).
    try:
        text = str(guesser._send_command_wrapper("show version"))  # type: ignore[attr-defined]
    except Exception:
        return None
    for pattern, device_type in OUR_SIGNATURES:
        if re.search(pattern, text):
            return device_type
    return None


__all__ = ["OUR_SIGNATURES", "detect_device_type", "our_signature"]
