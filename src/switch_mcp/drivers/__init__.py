"""Per-OS drivers. See ``base.py`` for the contract and ``registry.py`` to add one."""

from __future__ import annotations

from .base import Capability, Identity, SwitchDriver
from .registry import DEFAULT_PLATFORM, canonical_platform, get_driver, list_drivers

__all__ = [
    "DEFAULT_PLATFORM",
    "Capability",
    "Identity",
    "SwitchDriver",
    "canonical_platform",
    "get_driver",
    "list_drivers",
]
