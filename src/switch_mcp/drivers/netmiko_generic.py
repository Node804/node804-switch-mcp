"""Generic CLI-only driver for any Netmiko device type we have no driver for.

Platform name: ``netmiko:<device_type>`` (e.g. ``netmiko:cisco_ios``). The
switch is reachable over SSH via Netmiko and ``run_show_command`` works
(read-only verbs only). Structured tools (health summary, find_host, ...) report
"not supported on platform netmiko:<type>" until a real driver is written and
verified against that OS's output — they never guess.

``check_connectivity`` / ``get_version`` return the raw version text, since
there is no parser to extract model and firmware.
"""

from __future__ import annotations

import re
from typing import Any, Final

from ..transports.base import CommandResult
from .base import VERSION, Capability, CapArgs, Identity, SwitchDriver

PREFIX: Final = "netmiko:"

# Vendors whose read command is not "show".
_DISPLAY_VENDORS: Final = ("huawei", "hp_comware", "h3c")


def netmiko_device_types() -> frozenset[str]:
    """Device types Netmiko supports for SSH (empty if Netmiko is unavailable)."""
    try:
        from netmiko.ssh_dispatcher import CLASS_MAPPER_BASE
    except ImportError:  # pragma: no cover - netmiko is a hard dependency
        return frozenset()
    return frozenset(k for k in CLASS_MAPPER_BASE if not k.endswith("_telnet"))


def _read_verbs(device_type: str) -> tuple[str, ...]:
    return ("display",) if device_type.startswith(_DISPLAY_VENDORS) else ("show",)


def _parse_version(results: list[CommandResult], _args: CapArgs | None = None) -> dict[str, Any]:
    text = "\n".join(r.output for r in results if r.output).strip()
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    out: dict[str, Any] = {"raw": "\n".join(lines[:25])} if lines else {}
    m = re.search(r"(?im)^\s*(\S+)\s+uptime is\s+(.+?)\s*$", text)  # Cisco-style
    if m:
        out["hostname"], out["uptime"] = m.group(1), m.group(2)
    return out


class NetmikoGenericDriver(SwitchDriver):
    """CLI-only access through Netmiko for one device type."""

    supported_transports = ("ssh",)
    default_transport = "ssh"

    def __init__(self, device_type: str) -> None:
        self.device_type = device_type
        self.netmiko_device_type = device_type
        self.platform = f"{PREFIX}{device_type}"  # type: ignore[misc]
        self.display_name = f"Netmiko '{device_type}' (CLI only, no structured parsers)"  # type: ignore[misc]
        self.read_verbs = _read_verbs(device_type)  # type: ignore[misc]
        self.notes = (  # type: ignore[misc]
            "Generic Netmiko session: run_show_command works; structured tools are not "
            "supported until a driver for this OS is written and verified."
        )

    def capabilities(self) -> dict[str, Capability]:
        verb = self.read_verbs[0]
        return {
            VERSION: Capability(VERSION, "single", lambda _a: [f"{verb} version"], _parse_version)
        }

    def identity(self, results: list[CommandResult]) -> Identity:
        v = _parse_version(results)
        raw = str(v.get("raw") or "")
        return Identity(
            hostname=v.get("hostname"),
            uptime=v.get("uptime"),
            extra={"version_text": raw.splitlines()[0] if raw else None},
        )


__all__ = ["PREFIX", "NetmikoGenericDriver", "netmiko_device_types"]
