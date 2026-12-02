"""Shared plumbing for every tool: resolve -> run capability -> parse -> shape.

The single entry point is :func:`run_capability`. It guarantees the suite's
"no confident-empty" rule: any resolve / transport / command failure comes
back as ``{"error": ...}``, and a parser that finds nothing in non-empty
output returns the raw text with a ``parse_warning`` instead of ``items: []``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, Final

from mcp.server.fastmcp import FastMCP
from node804_mcp_toolkit import ModeGate, Pagination, TlsConfig, filter_by_pattern, paginate
from pydantic import Field

from .._redact import redact_exception
from ..drivers.base import CapArgs
from ..parsing import filter_lines
from ..session import ResolveError, SwitchSession, get_session
from ..transports.base import CommandResult, TransportError

RAW_FALLBACK_CHARS: Final = 6000

SwitchParam = Annotated[
    str | None,
    Field(
        default=None,
        description=(
            "Name of the configured switch to target. Optional when exactly one switch "
            "is configured (or the SWITCH_HOST env fallback is used); REQUIRED when several "
            "are configured. Use list_switches to see names."
        ),
    ),
]


@dataclass(frozen=True)
class ToolContext:
    mcp: FastMCP
    gate: ModeGate
    tls: TlsConfig
    audit_sink: Any = None

    def session(self, switch: str | None) -> SwitchSession | dict[str, Any]:
        try:
            return get_session(switch, self.tls)
        except ResolveError as err:
            return {"error": str(err)}
        except Exception as err:  # transport construction issues (bad scheme etc.)
            return {"error": redact_exception(err)}


async def run_blocking[T](fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: fn(*args, **kwargs))


async def execute(
    session: SwitchSession, commands: list[str]
) -> list[CommandResult] | dict[str, Any]:
    """Run commands; return results or an ``{"error": ...}`` dict."""
    try:
        results = await run_blocking(session.transport.run, commands)
    except TransportError as err:
        return {"error": err.message, "switch": session.entry.name}
    except Exception as err:
        return {"error": f"Unexpected error: {redact_exception(err)}", "switch": session.entry.name}
    failed = [r for r in results if not r.ok]
    if failed:
        r = failed[0]
        out: dict[str, Any] = {"error": f"Command '{r.command}' failed: {r.error}"}
        if r.error_code is not None:
            out["error_code"] = r.error_code
        if r.output:
            out["output"] = r.output[:1000]
        return out
    return results


class CapError(dict[str, Any]):
    """Marker type: a batch entry that failed (unsupported / command error / parse bug)."""


async def run_batch(
    session: SwitchSession, requests: dict[str, tuple[str, CapArgs]]
) -> dict[str, Any] | CapError:
    """Run several capabilities in ONE transport call (one SSH login / one RPC POST).

    ``requests`` maps a caller key -> ``(capability, args)``. Returns key -> parsed
    value, or a :class:`CapError` for that key when the capability is unsupported,
    its command failed, or its parser raised. A transport failure (switch
    unreachable / auth) fails the whole batch: the return value is then a single
    ``CapError`` with ``"error"`` set.
    """
    driver = session.driver
    plan: list[tuple[str, Any, CapArgs, int, int]] = []
    commands: list[str] = []
    out: dict[str, Any] = {}
    for key, (cap_name, args) in requests.items():
        cap = driver.capability(cap_name)
        if cap is None:
            out[key] = CapError(error=f"'{cap_name}' not supported on {driver.platform}")
            continue
        cmds = cap.build(args)
        plan.append((key, cap, args, len(commands), len(commands) + len(cmds)))
        commands.extend(cmds)
    if not commands:
        return out
    try:
        results = await run_blocking(session.transport.run, commands)
    except TransportError as err:
        return CapError(error=err.message, switch=session.entry.name)
    except Exception as err:
        return CapError(
            error=f"Unexpected error: {redact_exception(err)}", switch=session.entry.name
        )
    for key, cap, args, start, end in plan:
        chunk = results[start:end]
        bad = next((r for r in chunk if not r.ok), None)
        if bad is not None:
            out[key] = CapError(error=f"'{bad.command}' failed: {bad.error}")
            continue
        try:
            out[key] = cap.parse(chunk, args) if cap.parse else _raw(chunk)
        except Exception as err:
            out[key] = CapError(error=f"parser error: {redact_exception(err)}")
    return out


def _raw(results: list[CommandResult]) -> str:
    return "\n".join(r.output for r in results if r.output).strip()


async def run_capability(
    ctx: ToolContext,
    switch: str | None,
    capability: str,
    args: CapArgs | None = None,
    *,
    verbose: bool = False,
    fields: list[str] | None = None,
    pattern: str | None = None,
    pagination: Pagination | None = None,
) -> dict[str, Any]:
    args = args or {}
    session = ctx.session(switch)
    if isinstance(session, dict):
        return session
    driver = session.driver
    cap = driver.capability(capability)
    if cap is None:
        return {
            "error": f"'{capability}' is not supported by the '{driver.platform}' driver "
            f"(switch '{session.entry.name}'). Try run_show_command.",
            "supported": sorted(driver.capabilities()),
        }
    if args.get("interface"):
        bad = driver.validate_interface(str(args["interface"]))
        if bad:
            return {"error": bad}

    commands = cap.build(args)
    results = await execute(session, commands)
    if isinstance(results, dict):
        return results

    meta = {
        "switch": session.entry.name,
        "platform": driver.platform,
        "command": "; ".join(commands),
    }
    raw = _raw(results)

    if cap.shape == "text":
        text = cap.parse(results, args) if cap.parse else raw
        lines = filter_lines(str(text).splitlines(), pattern)
        page = pagination or Pagination(limit=1000)
        chunk = paginate(lines, page.limit, page.offset)
        return {
            **meta,
            "total_lines": len(lines),
            "offset": page.offset,
            "count": len(chunk),
            "output": "\n".join(chunk),
        }

    try:
        parsed = cap.parse(results, args) if cap.parse else None
    except Exception as err:  # a parser bug must not hide the device's answer
        parsed = None
        meta["parse_warning"] = f"Parser error: {redact_exception(err)}"

    if cap.shape == "single":
        if not parsed:
            return {
                **meta,
                "parse_warning": meta.get("parse_warning")
                or "Output could not be parsed; returning raw text.",
                "raw": raw[:RAW_FALLBACK_CHARS],
            }
        item = dict(parsed)
        if fields:
            item = {k: v for k, v in item.items() if k in fields}
        elif not verbose and cap.lean_fields:
            item = {k: v for k, v in item.items() if k in cap.lean_fields}
        if verbose:
            item["raw"] = raw
        return {**meta, **item}

    items: list[dict[str, Any]] = list(parsed or [])
    if not items:
        out: dict[str, Any] = {**meta, "total": 0, "count": 0, "items": []}
        if cap.header_re is not None and cap.header_re.search(raw) and "parse_warning" not in meta:
            return out  # header printed, no rows: genuinely empty
        if raw and len(raw.splitlines()) > 3:
            out["parse_warning"] = meta.get("parse_warning") or (
                "No rows parsed from non-empty output — the format may differ from what "
                "the driver expects. Raw output included; do not read this as 'none'."
            )
            out["raw"] = raw[:RAW_FALLBACK_CHARS]
        return out
    filtered = [dict(i) for i in filter_by_pattern(items, pattern, name_field=cap.name_field)]
    page = pagination or Pagination()
    rows: list[dict[str, Any]] = paginate(filtered, page.limit, page.offset)
    if fields:
        rows = [{k: v for k, v in i.items() if k in fields} for i in rows]
    elif not verbose and cap.lean_fields:
        rows = [{k: v for k, v in i.items() if k in cap.lean_fields} for i in rows]
    return {**meta, "total": len(filtered), "count": len(rows), "items": rows}


__all__ = [
    "CapError",
    "SwitchParam",
    "ToolContext",
    "execute",
    "run_batch",
    "run_blocking",
    "run_capability",
]
