"""Driver registry: platform name / alias -> driver instance.

Resolution order for a platform string:

1. **One of our drivers** (by platform name or alias, case-insensitive). Netmiko's
   names for the OSes we cover are aliases too (``hp_procurve`` ->
   ``arubaos-switch``, ``aruba_aoscx`` -> ``aoscx``, ``fiberstore_fsosv2`` ->
   ``fsos``), so our verified parsers win wherever they exist.
2. **Netmiko** for any other device type it supports, as a CLI-only platform
   ``netmiko:<device_type>`` (a bare Netmiko name works too).
   ``netmiko:<type>`` is always the generic driver, even for an OS we cover —
   that is how a human opts out of our driver for a switch.

To add an OS: write ``drivers/<os>.py`` with a :class:`SwitchDriver`
subclass and add it to ``_DRIVER_CLASSES`` below.
"""

from __future__ import annotations

from typing import Final

from .aoscx import AosCxDriver
from .arubaos_switch import ArubaOsSwitchDriver
from .base import SwitchDriver
from .fsos import FsosDriver
from .netmiko_generic import PREFIX, NetmikoGenericDriver, netmiko_device_types

_DRIVER_CLASSES: Final[tuple[type[SwitchDriver], ...]] = (
    FsosDriver,
    ArubaOsSwitchDriver,
    AosCxDriver,
)

AUTO_PLATFORM: Final = "auto"
"""Detect the OS over SSH (at add time by setup; on first use by the server)."""
DEFAULT_PLATFORM: Final = AUTO_PLATFORM

_instances: dict[str, SwitchDriver] = {}
_lookup: dict[str, str] = {}
_generic: dict[str, NetmikoGenericDriver] = {}

for _cls in _DRIVER_CLASSES:
    _instances[_cls.platform] = _cls()
    _lookup[_cls.platform.lower()] = _cls.platform
    for _alias in _cls.aliases:
        _lookup[_alias.lower()] = _cls.platform


def _netmiko_type(key: str) -> str | None:
    """``netmiko:cisco_ios`` / ``cisco_ios`` -> ``cisco_ios`` if Netmiko supports it."""
    dt = key[len(PREFIX) :] if key.startswith(PREFIX) else key
    return dt if dt in netmiko_device_types() else None


def canonical_platform(platform: str | None) -> str | None:
    key = (platform or DEFAULT_PLATFORM).strip().lower()
    if key == AUTO_PLATFORM:
        return AUTO_PLATFORM
    if not key.startswith(PREFIX) and key in _lookup:
        return _lookup[key]
    dt = _netmiko_type(key)
    return f"{PREFIX}{dt}" if dt else None


def get_driver(platform: str | None) -> SwitchDriver | None:
    """Resolve a platform name or alias (case-insensitive) to its driver."""
    canonical = canonical_platform(platform)
    if canonical is None or canonical == AUTO_PLATFORM:
        return None
    if canonical.startswith(PREFIX):
        dt = canonical[len(PREFIX) :]
        if dt not in _generic:
            _generic[dt] = NetmikoGenericDriver(dt)
        return _generic[dt]
    return _instances.get(canonical)


def is_generic(driver: SwitchDriver) -> bool:
    return isinstance(driver, NetmikoGenericDriver)


def list_drivers() -> list[SwitchDriver]:
    """Our own drivers (Netmiko's device types are listed by list_netmiko_types)."""
    return list(_instances.values())


def list_netmiko_types() -> list[str]:
    return sorted(netmiko_device_types())


__all__ = [
    "AUTO_PLATFORM",
    "DEFAULT_PLATFORM",
    "canonical_platform",
    "get_driver",
    "is_generic",
    "list_drivers",
    "list_netmiko_types",
]
