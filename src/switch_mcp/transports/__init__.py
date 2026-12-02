"""Transports: how commands reach a switch (JSON-RPC, AOS-CX REST, SSH, or auto)."""

from __future__ import annotations

from .base import CommandResult, OutputFormat, Transport, TransportError
from .rest import RestTransport
from .rpc import RpcTransport
from .ssh import CliProfile, SshTransport


class AutoTransport(Transport):
    """Try the primary transport; fall back to the secondary only when the
    primary is *unavailable* (refused / 404 / timeout) — never on bad creds.

    Remembers which one worked so later calls skip the failed probe.
    """

    name = "auto"

    def __init__(self, primary: Transport, secondary: Transport) -> None:
        self.primary = primary
        self.secondary = secondary
        self.active: Transport | None = None

    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        if self.active is not None:
            return self.active.run(commands, fmt=fmt)
        try:
            out = self.primary.run(commands, fmt=fmt)
            self.active = self.primary
            return out
        except TransportError as err:
            if not err.retryable_with_other_transport:
                raise
            try:
                out = self.secondary.run(commands, fmt=fmt)
            except TransportError as err2:
                raise TransportError(
                    f"{self.primary.name}: {err.message} | {self.secondary.name}: {err2.message}"
                ) from err2
            self.active = self.secondary
            return out

    @property
    def active_name(self) -> str | None:
        return self.active.name if self.active else None

    def close(self) -> None:
        self.primary.close()
        self.secondary.close()


__all__ = [
    "AutoTransport",
    "CliProfile",
    "CommandResult",
    "OutputFormat",
    "RestTransport",
    "RpcTransport",
    "SshTransport",
    "Transport",
    "TransportError",
]
