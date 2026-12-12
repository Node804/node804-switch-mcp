"""Generic driver for any Netmiko device type we have no driver for.

Platform name: ``netmiko:<device_type>`` (e.g. ``netmiko:cisco_ios``). The switch
is reached over SSH via Netmiko; ``run_show_command`` works (read-only verbs only)
and so do the text tools (running config, redacted; logs).

For common switch OSes (Cisco IOS/IOS-XE/NX-OS, Arista EOS, Junos, HPE Comware,
Huawei VRP) the structured tools are answered through ntc-templates parsers
(:mod:`.ntc`), so health summaries, find_host and topology include these
switches. Anything without a template reports "not supported" — never guessed.
"""

from __future__ import annotations

import re
from typing import Any, Final

from ..transports.base import CommandResult
from . import ntc
from .base import VERSION, Capability, CapArgs, Identity, SwitchDriver

PREFIX: Final = "netmiko:"

# Version command where it is not "<verb> version".
_VERSION_CMD: Final = {
    "fortinet": "get system status",
    "mikrotik_routeros": "/system resource print",
    "paloalto_panos": "show system info",
}
# Read commands refused per platform, on top of ALWAYS_BLOCKED_READS. PAN-OS
# config is XML with password hashes and encrypted keys.
_BLOCKED: Final = {
    "paloalto_panos": ("show config",),
}
# FortiOS 'get <path>' prints the configuration under that path (admins, users,
# VPN PSKs, certificates with private keys), so only these operational subtrees
# may be read; everything else is refused.
_FORTINET_GETS: Final = (
    "get system status",
    "get system interface",
    "get system arp",
    "get system performance status",
    "get system ha status",
    "get system session-info",
    "get system fortiguard-service status",
    "get router info",
    "get router info6",
    "get hardware status",
    "get hardware nic",
    "get vpn ipsec tunnel summary",
)


def netmiko_device_types() -> frozenset[str]:
    """Device types Netmiko supports for SSH (empty if Netmiko is unavailable)."""
    try:
        from netmiko.ssh_dispatcher import CLASS_MAPPER_BASE
    except ImportError:  # pragma: no cover - netmiko is a hard dependency
        return frozenset()
    return frozenset(k for k in CLASS_MAPPER_BASE if not k.endswith("_telnet"))


def _read_verbs(device_type: str) -> tuple[str, ...]:
    return (ntc.read_verb(device_type),)


def _parse_version(results: list[CommandResult], _args: CapArgs | None = None) -> dict[str, Any]:
    text = "\n".join(r.output for r in results if r.output).strip()
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    out: dict[str, Any] = {"raw": "\n".join(lines[:25])} if lines else {}
    m = re.search(r"(?im)^\s*(\S+)\s+uptime is\s+(.+?)\s*$", text)  # Cisco-style
    if m:
        out["hostname"], out["uptime"] = m.group(1), m.group(2)
    return out


class NetmikoGenericDriver(SwitchDriver):
    """Netmiko session for one device type; structured tools where ntc-templates
    covers the OS (see :mod:`.ntc`), CLI text tools otherwise."""

    supported_transports = ("ssh",)
    default_transport = "ssh"

    def __init__(self, device_type: str) -> None:
        self.device_type = device_type
        self.netmiko_device_type = device_type
        self.platform = f"{PREFIX}{device_type}"  # type: ignore[misc]
        self.read_verbs = _read_verbs(device_type)  # type: ignore[misc]
        self.ntc = ntc.ntc_platform(device_type)
        self.blocked_read_commands = _BLOCKED.get(self.ntc or "", ())  # type: ignore[misc]
        self._caps: dict[str, Capability] | None = None
        if self.ntc:
            self.display_name = (  # type: ignore[misc]
                f"Netmiko '{device_type}' (structured via ntc-templates '{self.ntc}')"
            )
            self.notes = (  # type: ignore[misc]
                "Generic Netmiko session. Structured tools parse the switch's output with "
                "community ntc-templates parsers (not verified against this fleet); a "
                "format they don't match returns parse_warning + raw, never an empty "
                "answer. Tools without a template say 'not supported'."
            )
        else:
            self.display_name = f"Netmiko '{device_type}' (CLI only, no structured parsers)"  # type: ignore[misc]
            self.notes = (  # type: ignore[misc]
                "Generic Netmiko session: run_show_command, running config (redacted) and "
                "logs work; structured tools are not supported until ntc-templates "
                "coverage or a driver for this OS is added."
            )

    def capabilities(self) -> dict[str, Capability]:
        if self._caps is None:
            verb = self.read_verbs[0]
            version_cmd = _VERSION_CMD.get(self.ntc or "", f"{verb} version")
            caps: dict[str, Capability] = {
                VERSION: Capability(VERSION, "single", lambda _a: [version_cmd], _parse_version)
            }
            caps.update(ntc.text_capabilities(verb, self.ntc))
            structured = ntc.structured_capabilities(self.device_type)
            if VERSION in structured:
                structured[VERSION] = _with_raw_version(structured[VERSION])
            caps.update(structured)
            self._caps = caps
        return self._caps

    def validate_read_command(self, command: str) -> tuple[str | None, str | None]:
        if self.ntc == "mikrotik_routeros":
            return ntc.validate_routeros(command)
        cmd, err = super().validate_read_command(command)
        if cmd and self.ntc == "fortinet":
            head = " ".join(cmd.split("|")[0].lower().split())
            if not any(head == g or head.startswith(g + " ") for g in _FORTINET_GETS):
                return None, (
                    "FortiGate 'get' prints configuration, so only these are allowed: "
                    + ", ".join(_FORTINET_GETS)
                )
        return cmd, err

    def identity(self, results: list[CommandResult]) -> Identity:
        cap = self.capabilities()[VERSION]
        v: dict[str, Any] = {}
        if cap.parse is not None:
            try:
                v = dict(cap.parse(results, {}) or {})
            except Exception:  # a template mismatch must not break connectivity checks
                v = _parse_version(results)
        raw = str(v.get("raw") or _parse_version(results).get("raw") or "")
        return Identity(
            hostname=v.get("hostname"),
            model=v.get("model"),
            software_version=v.get("software_version"),
            serial=v.get("serial"),
            uptime=v.get("uptime"),
            extra={"version_text": raw.splitlines()[0] if raw else None},
        )


def _with_raw_version(cap: Capability) -> Capability:
    """Template-parsed version, falling back to the raw text when the template
    doesn't match this OS release (a version answer must never come back empty)."""
    inner = cap.parse
    assert inner is not None

    def parse(results: list[CommandResult], args: CapArgs | None = None) -> dict[str, Any]:
        try:
            parsed = dict(inner(results, args or {}) or {})
        except Exception:
            parsed = {}
        return parsed or _parse_version(results)

    return Capability(
        cap.name, cap.shape, cap.build, parse, lean_fields=None, description=cap.description
    )


__all__ = ["PREFIX", "NetmikoGenericDriver", "netmiko_device_types"]
