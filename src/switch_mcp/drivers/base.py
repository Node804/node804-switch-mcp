"""Driver contract: one subclass per switch operating system (any vendor).

A driver answers two questions for the OS-agnostic tool layer:

1. **What can this OS do?** — :meth:`SwitchDriver.capabilities` maps a
   standard capability name (``INTERFACES``, ``VLANS``, ...) to a
   :class:`Capability`: the CLI command(s) that answer it and a parser that
   turns the output into rows. A capability a driver doesn't list is reported
   to the caller as "not supported on platform X" — never faked.
2. **How do I talk to it?** — which transports it supports, which one to try
   first, and the :class:`CliProfile` (prompt, paging, error markers) the SSH
   transport needs.

Adding a new switch OS (another vendor, or another FS OS) means
writing one module in this package and registering it in ``registry.py``;
no tool changes.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final, Literal

from ..transports.base import CommandResult
from ..transports.ssh import CliProfile

# --- Standard capability names (the tool layer's vocabulary) ----------------

VERSION: Final = "version"
INTERFACES: Final = "interfaces"
INTERFACE_DETAIL: Final = "interface_detail"
INTERFACES_DETAIL: Final = "interfaces_detail"
"""Every port's detail (state, counters, last up/down) in one command."""
VLANS: Final = "vlans"
MAC_TABLE: Final = "mac_table"
LLDP_NEIGHBORS: Final = "lldp_neighbors"
TRANSCEIVERS: Final = "transceivers"
ENVIRONMENT: Final = "environment"
PORT_CHANNELS: Final = "port_channels"
SPANNING_TREE: Final = "spanning_tree"
IP_INTERFACES: Final = "ip_interfaces"
ARP: Final = "arp"
ROUTES: Final = "routes"
LOGS: Final = "logs"
RUNNING_CONFIG: Final = "running_config"
NTP: Final = "ntp"
MANAGEMENT_IP: Final = "management_ip"

CapArgs = dict[str, Any]
Shape = Literal["list", "single", "text"]


@dataclass(frozen=True)
class Capability:
    """How one OS answers one standard question.

    ``build`` turns already-validated tool arguments into CLI commands.
    ``parse`` turns the command results into:
      * ``list[dict]`` for ``shape="list"``,
      * ``dict`` for ``shape="single"``,
      * ``str`` for ``shape="text"`` (or leave ``parse`` None to pass output through).
    """

    name: str
    shape: Shape
    build: Callable[[CapArgs], list[str]]
    parse: Callable[[list[CommandResult], CapArgs], Any] | None = None
    name_field: str = "name"
    """Field the ``pattern`` filter matches on (list shape)."""
    header_re: re.Pattern[str] | None = None
    """Table header. Present with zero parsed rows = the table is genuinely empty."""
    lean_fields: tuple[str, ...] | None = None
    """Default response whitelist; None = everything the parser returns."""
    description: str = ""


@dataclass(frozen=True)
class Identity:
    """Normalized device identity, used by check_connectivity / get_version."""

    hostname: str | None = None
    model: str | None = None
    software_version: str | None = None
    serial: str | None = None
    uptime: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# Read-only command gate shared by every driver. A command is a verb from the
# driver's ``read_verbs`` followed by safe tokens, optionally piped into one
# of the driver's ``pipe_filters``. No ';', newlines, redirects, or other verbs.
# Refused on every platform, ours and Netmiko's: these print credential tables
# (SNMP communities / v3 users, crypto keys) or everything at once (tech dumps) in
# layouts no regex can reliably redact.
ALWAYS_BLOCKED_READS: Final = (
    "show snmp",
    "display snmp",
    "show crypto",
    "display crypto",
    "show tech",
    "display diagnostic-information",
)


def _matches_blocked(words: list[str], blocked: str) -> bool:
    """Word-by-word match with CLI abbreviation semantics.

    Switch CLIs accept any unambiguous prefix ("sh snm" = "show snmp-server"), so a
    plain string prefix check is bypassable. Each typed word after the verb blocks
    when it is a prefix of the blocked word ("snm" -> "snmp") or extends it
    ("snmpv3", "snmp-server" -> "snmp"). The verb itself was already matched
    exactly against read_verbs.
    """
    parts = blocked.lower().split()
    if len(words) < len(parts) or words[0].lower() != parts[0]:
        return False
    for typed, word in zip(words[1:], parts[1:], strict=False):
        t = typed.lower()
        if not (word.startswith(t) or t.startswith(word)):
            return False
    return True


_SAFE_CHARS_RE: Final = re.compile(r"^[A-Za-z0-9 _./:,()\-|\"*@+]+$")


class SwitchDriver(ABC):
    """Base class for a switch OS driver."""

    platform: ClassVar[str]
    """Registry key, e.g. ``"fsos"``."""
    display_name: ClassVar[str]
    aliases: ClassVar[tuple[str, ...]] = ()
    """Other names that select this driver (model numbers, OS names)."""
    models: ClassVar[tuple[str, ...]] = ()
    """Human-readable list of known-good models, for list_platforms."""
    supported_transports: ClassVar[tuple[str, ...]] = ("ssh",)
    default_transport: ClassVar[str] = "ssh"
    read_verbs: ClassVar[tuple[str, ...]] = ("show",)
    pipe_filters: ClassVar[tuple[str, ...]] = ("include", "exclude", "begin")
    blocked_read_commands: ClassVar[tuple[str, ...]] = ()
    """Prefixes of read commands that are still refused (e.g. ones that dump secrets)."""
    cli_profile: ClassVar[CliProfile] = CliProfile()
    interface_re: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9/_.:\-]{0,31}$")
    notes: ClassVar[str] = ""
    self_noise_log_re: ClassVar[re.Pattern[str] | None] = None
    netmiko_device_type: str | None = None
    """Netmiko device_type for this OS, used when a human sets ssh_engine 'netmiko'."""
    """Log lines this server's own read commands cause (ignored by health checks)."""

    @abstractmethod
    def capabilities(self) -> dict[str, Capability]:
        """Standard capability name -> :class:`Capability`."""

    def capability(self, name: str) -> Capability | None:
        return self.capabilities().get(name)

    @abstractmethod
    def identity(self, results: list[CommandResult]) -> Identity:
        """Build an :class:`Identity` from the VERSION capability's results."""

    # -- validation ----------------------------------------------------------

    def validate_read_command(self, command: str) -> tuple[str | None, str | None]:
        """Return ``(normalized_command, None)`` if safe, else ``(None, error)``."""
        cmd = " ".join(command.split())
        if not cmd:
            return None, "Empty command."
        if len(cmd) > 200:
            return None, "Command too long (max 200 characters)."
        if any(c in command for c in "\r\n;`$<>\\"):
            return None, "Command contains a forbidden character (newline, ';', '<', '>', ...)."
        if not _SAFE_CHARS_RE.match(cmd):
            return None, "Command contains characters outside the allowed set."
        head, *pipes = cmd.split("|")
        words = head.strip().split()
        if not words or words[0].lower() not in self.read_verbs:
            verbs = ", ".join(f"'{v}'" for v in self.read_verbs)
            return None, f"Only read-only commands starting with {verbs} are allowed."
        if len(words) < 2:
            return None, "Specify what to show, e.g. 'show interface status'."
        for blocked in (*ALWAYS_BLOCKED_READS, *self.blocked_read_commands):
            if _matches_blocked(words, blocked):
                return None, f"'{blocked}' is blocked by this server."
        for pipe in pipes:
            pw = pipe.strip().split(maxsplit=1)
            if not pw or pw[0].lower() not in self.pipe_filters or len(pw) < 2:
                allowed = ", ".join(self.pipe_filters)
                return None, f"Only '| <{allowed}> <text>' output filters are allowed."
        return cmd, None

    def validate_interface(self, name: str) -> str | None:
        """Return an error string when ``name`` isn't a plausible interface name."""
        if not self.interface_re.match(name):
            return f"Invalid interface name '{name}' for platform '{self.platform}'."
        return None

    def describe(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "display_name": self.display_name,
            "aliases": list(self.aliases),
            "models": list(self.models),
            "transports": list(self.supported_transports),
            "default_transport": self.default_transport,
            "capabilities": sorted(self.capabilities()),
            "notes": self.notes,
        }


def one(cmd: str) -> Callable[[CapArgs], list[str]]:
    """``build`` helper for a capability that is a single fixed command."""
    return lambda _args: [cmd]


__all__ = [
    "ARP",
    "ENVIRONMENT",
    "INTERFACES",
    "INTERFACES_DETAIL",
    "INTERFACE_DETAIL",
    "IP_INTERFACES",
    "LLDP_NEIGHBORS",
    "LOGS",
    "MAC_TABLE",
    "MANAGEMENT_IP",
    "NTP",
    "PORT_CHANNELS",
    "ROUTES",
    "RUNNING_CONFIG",
    "SPANNING_TREE",
    "TRANSCEIVERS",
    "VERSION",
    "VLANS",
    "CapArgs",
    "Capability",
    "Identity",
    "Shape",
    "SwitchDriver",
    "one",
]
