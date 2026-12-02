"""FastMCP server entrypoint for switch-mcp.

Environment variables:

| Var                      | Purpose                                                        |
|--------------------------|----------------------------------------------------------------|
| ``SWITCH_MODE``              | RBAC mode. Only ``read`` tools exist today. Default: read.     |
| ``SWITCH_AUDIT_LOG``         | Path to JSON-lines audit log. Unset = audit disabled.          |
| ``SWITCH_TLS_VERIFY``        | true (default) / false — only used for ``rpc_scheme: https``.  |
| ``SWITCH_TLS_CA``            | Optional custom CA bundle for HTTPS RPC.                       |
| ``SWITCH_SWITCHES_CONFIG``   | Override path for switches.json.                               |
| ``SWITCH_HOST`` / ``SWITCH_USERNAME`` / ``SWITCH_PASSWORD`` | Single-switch fallback.                 |
| ``SWITCH_PLATFORM``          | Fallback platform (default ``fsos``).                          |
| ``SWITCH_TRANSPORT``         | Fallback transport: auto (default) / rpc / ssh.                |
| ``SWITCH_API_TIMEOUT``       | Per-request timeout seconds. Default 30.                       |
| ``SWITCH_SSH_HOST_KEY_POLICY`` | tofu (default) / strict / insecure.                          |
| ``SWITCH_SSH_KNOWN_HOSTS``   | known_hosts path. Default ~/.config/switch-mcp/known_hosts. |
"""

from __future__ import annotations

import os
import sys

from mcp.server.fastmcp import FastMCP
from node804_mcp_toolkit import Mode, ModeGate, describe_tls, open_sink, resolve_tls_config

from . import __version__
from .config.switches import is_multi_switch, load_switch_config
from .drivers import list_drivers
from .tools._common import ToolContext
from .tools.diagnostics import register_diagnostic_tools
from .tools.read import register_read_tools
from .tools.status import register_status_tools

audit_sink = open_sink(env_var="SWITCH_AUDIT_LOG")
tls_config = resolve_tls_config(dict(os.environ), prefix="SWITCH")
gate = ModeGate.from_env(env_var="SWITCH_MODE", default=Mode.READ, audit_sink=audit_sink)

SERVER_INSTRUCTIONS = """\
Network switch tool semantics — read before interpreting results.

Read-only server. Every tool runs 'show' commands; configuration is never
changed. run_show_command refuses anything but read verbs.

Switches run different OSes; each configured switch has a 'platform' driver
(list_platforms). Tools are OS-agnostic: a tool the driver can't answer returns
an error naming the platform — fall back to run_show_command, don't assume.

Port names follow the switch's own OS — pass them exactly as the switch shows
them. FSOS (FS S5850/S5850C/S5460C/S8050): eth-<slot>-<port> (eth-0-1), LAGs
agg<N>, SVIs vlan<N>. ArubaOS-Switch (HPE/Aruba 2930/3810/5400R, ProCurve):
A1 / 1/A1 on chassis, 1 or 1/1 on fixed/stacked units, trunks Trk<N>, VLAN
interfaces vlan <N>. AOS-CX (CX 6000/6200/6300): 1/1/1 (member/slot/port),
lag<N>, vlan<N>. MACs are normalized; any common MAC format is accepted.

A result with "error" means the switch could not be asked or rejected the
command — never read that as "nothing configured". A result with
"parse_warning" + "raw" means the CLI answered but the parser didn't recognise
the format: read the raw text instead of trusting an empty items list.

Start with the composite diagnostics — one login each, server-side analysis,
small answers: get_health_summary ("is it OK?"), find_problem_ports,
get_port_report (one port, everything), find_host ("where is this IP/MAC
plugged in?" across all switches), get_fleet_summary, get_topology. Use the
single-purpose get_* tools only for detail they don't cover. Counter figures
are lifetime totals until a second call reports deltas. Use pattern=/fields=/pagination to stay token-lean;
get_running_config is large — pass interface= or pattern=.

Multi-switch: when several switches are configured, pass 'switch' (see
list_switches).
"""

mcp = FastMCP("switch-mcp", instructions=SERVER_INSTRUCTIONS)
ctx = ToolContext(mcp=mcp, gate=gate, tls=tls_config, audit_sink=audit_sink)

register_status_tools(ctx, audit_sink=audit_sink)
register_read_tools(ctx)
register_diagnostic_tools(ctx)


def main() -> None:
    """Entry point for the ``node804-switch`` console script."""
    load_switch_config()
    print(f"switch-mcp {__version__} starting", file=sys.stderr)
    print(f"Switch TLS:   {describe_tls(tls_config)}", file=sys.stderr)
    print(f"Switch RBAC:  {gate.describe()}", file=sys.stderr)
    print(f"Switch audit: {audit_sink.describe()}", file=sys.stderr)
    print(f"Switch drivers: {', '.join(d.platform for d in list_drivers())}", file=sys.stderr)
    mode = "multiple switches" if is_multi_switch() else "single switch / env fallback"
    print(f"Switch switches: {mode}", file=sys.stderr)
    mcp.run()


if __name__ == "__main__":
    main()
