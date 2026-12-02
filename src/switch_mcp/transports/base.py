"""Transport contract: run a list of CLI commands, get one result per command.

A transport is deliberately dumb — it moves command strings to the switch and
raw output back. It knows nothing about what the commands mean (that is the
driver's job) and never decides whether a command is safe to run (that is the
tool layer's job, before the transport is ever called).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

OutputFormat = Literal["text", "json"]


class TransportError(Exception):
    """Auth / connection / protocol failure — the switch could not be asked.

    Distinct from a *command* failure (bad syntax, unsupported command), which
    is reported per-command in :class:`CommandResult.error` so one bad command
    in a batch doesn't hide the others' output.
    """

    def __init__(self, message: str, *, retryable_with_other_transport: bool = False) -> None:
        super().__init__(message)
        self.message = message
        # True when the failure means "this transport isn't available on that
        # switch" (connection refused, 404 on the API path) rather than "the
        # switch rejected us" (401). The ``auto`` transport only falls back on
        # the former — never re-tries bad credentials over a second protocol.
        self.retryable_with_other_transport = retryable_with_other_transport


@dataclass
class CommandResult:
    """Output of one CLI command."""

    command: str
    output: str = ""
    """Raw CLI text (``sourceDetails`` on RPC, screen text on SSH)."""
    data: Any = None
    """Structured payload when the transport returned JSON for this command."""
    error: str | None = None
    """Command-level failure text. None = the command ran."""
    error_code: int | None = None
    warnings: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.error is None


class Transport(ABC):
    """Run CLI commands on one switch."""

    name: str = "base"

    @abstractmethod
    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        """Execute ``commands`` in order (privileged EXEC mode) and return one
        :class:`CommandResult` per command.

        Raises :class:`TransportError` when the switch can't be reached or
        rejects the session. ``fmt="json"`` is a request, not a guarantee — a
        transport that can't produce JSON returns text and leaves ``data`` None.
        """

    def close(self) -> None:  # noqa: B027 - optional hook, default no-op
        """Release any held connection."""


__all__ = ["CommandResult", "OutputFormat", "Transport", "TransportError"]
