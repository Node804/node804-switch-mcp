"""Identify a switch's OS over SSH: Netmiko's SSHDetect, then our own
``show version`` signatures for OSes it misses (e.g. FSOS 3.x).

Used by ``node804-switch-setup add`` (platform ``auto``, the default) and by the
server for a switch whose configured platform is ``auto``.
"""

from __future__ import annotations

import contextlib
import re


def detect_device_type(
    host: str, port: int, logins: list[tuple[str, str]]
) -> tuple[str | None, str]:
    """Netmiko SSHDetect with each candidate login until one authenticates.
    Returns (best device_type or None, message)."""
    from netmiko import SSHDetect
    from netmiko.exceptions import NetmikoAuthenticationException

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
            )
        except NetmikoAuthenticationException:
            last = f"login as '{username}' failed"
            continue
        except Exception as err:
            return None, f"could not connect: {type(err).__name__}"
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
