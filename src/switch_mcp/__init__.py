"""Token-efficient, read-only MCP server for network switches.

Switch vendors (and often one vendor's product lines) run different operating
systems, so the server is split into three layers:

  1. **Transports** (``transports/``) — how commands reach a switch:
     JSON-RPC over HTTP(S) (``rpc``) or an interactive SSH shell (``ssh``).
  2. **Drivers** (``drivers/``) — one per switch OS (FS.com FSOS, HPE
     ArubaOS-Switch, ...). A driver knows which CLI command answers each
     logical question ("interfaces", "vlans", ...) and how to parse its output.
     Adding a new OS = adding one driver module.
  3. **Tools** (``tools/``) — OS-agnostic MCP tools that ask the configured
     switch's driver for a capability and return lean, shaped results.

See the README for installation, configuration, and the tool catalog.
"""

from __future__ import annotations

import os

__version__ = "0.2.0"

# Renamed from fs-switch-mcp: honour the old FS_* variables when the matching
# SWITCH_* one is not set, so existing client configs keep working.
for _k, _v in list(os.environ.items()):
    if _k.startswith("FS_"):
        os.environ.setdefault("SWITCH_" + _k[3:], _v)
