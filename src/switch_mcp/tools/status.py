"""Diagnostics + registry tools: server_status, check_connectivity, list_switches,
list_platforms, and the run_show_command escape hatch.

Adding / editing switches and credentials is deliberately NOT an MCP tool: a
prompt-injected "add switch at attacker.example" would inherit the shared
credential on first login. That lives only in the ``node804-switch-setup``
CLI the operator runs themselves.
"""

from __future__ import annotations

from typing import Annotated, Any

from node804_mcp_toolkit import AuditSink, Mode, Pagination, describe_tls
from pydantic import Field

from ..config.switches import (
    get_defaults,
    is_multi_switch,
    list_switch_entries,
    resolve_switch,
)
from ..config_redact import redact_config
from ..drivers import base as caps
from ..drivers import list_drivers
from ..drivers.ntc import NETMIKO_TO_NTC, structured_capabilities
from ..parsing import filter_lines
from ..transports.ssh import default_known_hosts_path
from ._common import SwitchParam, ToolContext, execute

ShowCommand = Annotated[
    str,
    Field(
        min_length=6,
        max_length=200,
        description=(
            "A full read-only CLI command, e.g. 'show interface eth-0-1' or "
            "'show running-config | include snmp'. Must start with a read verb for the "
            "switch's platform ('show' on FSOS); only '| include/exclude/begin' filters "
            "are allowed. Anything else is refused before reaching the switch."
        ),
    ),
]


def register_status_tools(ctx: ToolContext, *, audit_sink: AuditSink) -> None:
    gate, mcp = ctx.gate, ctx.mcp

    @gate.tool(mcp, required=Mode.READ)
    async def server_status() -> dict[str, Any]:
        """Local posture: RBAC mode, tool counts, TLS, audit, SSH host-key policy, and
        the configured switches. No network call — use check_connectivity for that."""
        import os

        s = gate.summary()
        return {
            "mode": s["mode"],
            "tools_total": s["tools_total"],
            "tools_enabled": s["tools_enabled"],
            "blocked_tools": s["blocked_tools"],
            "tls": describe_tls(ctx.tls),
            "audit": audit_sink.describe(),
            "ssh": {
                "host_key_policy": os.environ.get("SWITCH_SSH_HOST_KEY_POLICY", "tofu"),
                "known_hosts": str(default_known_hosts_path()),
                "engine_default": os.environ.get("SWITCH_SSH_ENGINE", "auto"),
                "engine_rule": "our SSH code where we have a driver, Netmiko otherwise; "
                "per-switch ssh_engine or SWITCH_SSH_ENGINE=netmiko forces Netmiko",
            },
            "switches": {
                "configured": list_switch_entries(),
                "multi_switch": is_multi_switch(),
                "defaults": get_defaults(),
            },
            "platforms": [d.platform for d in list_drivers()],
        }

    @gate.tool(mcp, required=Mode.READ)
    async def check_connectivity(switch: SwitchParam = None) -> dict[str, Any]:
        """Live login + 'show version' round-trip. Reports which transport answered
        (rpc or ssh) and the device identity, or ``reachable: false`` with the error."""
        session = ctx.session(switch)
        if isinstance(session, dict):
            return {"reachable": False, **session}
        cap = session.driver.capability(caps.VERSION)
        if cap is None:
            return {"reachable": False, "error": "Driver has no version capability"}
        results = await execute(session, cap.build({}))
        if isinstance(results, dict):
            return {"reachable": False, **results}
        ident = session.driver.identity(results)
        return {
            "reachable": True,
            "switch": session.entry.name,
            "host": session.entry.host,
            "platform": session.driver.platform,
            "transport": session.transport_in_use,
            "hostname": ident.hostname,
            "model": ident.model,
            "software_version": ident.software_version,
            "serial": ident.serial,
            "uptime": ident.uptime,
        }

    @gate.tool(mcp, required=Mode.READ)
    async def list_switches() -> dict[str, Any]:
        """Configured switches (name, host, platform, transport) and shared defaults.
        Never returns passwords."""
        from ..session import detected_platform

        entries = list_switch_entries()
        for e in entries:
            if str(e.get("platform") or "").lower() == "auto":
                se = resolve_switch(e["name"])
                found = detected_platform(se) if se else None
                e["detected_platform"] = found or "not yet (detected on first use)"
        return {
            "count": len(entries),
            "multi_switch": is_multi_switch(),
            "defaults": get_defaults(),
            "switches": entries,
        }

    @gate.tool(mcp, required=Mode.READ)
    async def list_platforms() -> dict[str, Any]:
        """Supported switch OS drivers: aliases, known models, transports, capabilities.
        Any other OS Netmiko knows works as a CLI-only 'netmiko:<device_type>' platform."""
        from ..drivers.registry import list_netmiko_types

        return {
            "platforms": [d.describe() for d in list_drivers()],
            "netmiko_fallback": {
                "device_types": len(list_netmiko_types()),
                "platform_form": "netmiko:<device_type>",
                "supports": (
                    "Structured tools via community ntc-templates parsers on the types "
                    "listed in 'structured'; CLI text tools (run_show_command, running "
                    "config, logs) on every type. Unrecognised output returns "
                    "parse_warning + raw."
                ),
                "structured": {
                    t: sorted(structured_capabilities(t)) for t in sorted(NETMIKO_TO_NTC)
                },
            },
        }

    @gate.tool(mcp, required=Mode.READ)
    async def run_show_command(
        command: ShowCommand,
        switch: SwitchParam = None,
        pattern: Annotated[
            str | None,
            Field(default=None, max_length=100, description="Keep only lines containing this."),
        ] = None,
        pagination: Pagination = Pagination(limit=300),
    ) -> dict[str, Any]:
        """Run any read-only CLI command not covered by a dedicated tool; returns raw text
        (line-paged). The server validates the command against the platform's read-only
        verbs before sending it — configuration commands are always refused."""
        session = ctx.session(switch)
        if isinstance(session, dict):
            return session
        cmd, err = session.driver.validate_read_command(command)
        if err or cmd is None:
            return {"error": err or "Invalid command"}
        results = await execute(session, [cmd])
        if isinstance(results, dict):
            return results
        # Same secret redaction as get_running_config: the escape hatch must not
        # return what the dedicated tool hides (e.g. 'show running-config').
        lines = filter_lines(redact_config(results[0].output).splitlines(), pattern)
        chunk = lines[pagination.offset : pagination.offset + pagination.limit]
        out: dict[str, Any] = {
            "switch": session.entry.name,
            "command": cmd,
            "total_lines": len(lines),
            "offset": pagination.offset,
            "count": len(chunk),
            "output": "\n".join(chunk),
        }
        if results[0].warnings:
            out["warnings"] = results[0].warnings
        return out


__all__ = ["register_status_tools"]
