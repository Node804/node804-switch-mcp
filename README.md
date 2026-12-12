# node804-switch-mcp

[![CI](https://github.com/Node804/node804-switch-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Node804/node804-switch-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/node804-switch)](https://pypi.org/project/node804-switch/)
[![Python](https://img.shields.io/pypi/pyversions/node804-switch)](https://pypi.org/project/node804-switch/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Node804/node804-switch-mcp/blob/main/LICENSE)

A token-efficient, **read-only** [Model Context Protocol](https://modelcontextprotocol.io)
server for **network switches**. Vendors (and product lines within a vendor)
run different operating systems, so the server is built around **pluggable
per-OS drivers**: one MCP per device class, one driver per switch OS.

## Architecture

```
tools/        OS-agnostic MCP tools: get_interfaces, get_vlans, get_mac_table, ...
   │  ask for a *capability* ("interfaces", "vlans", ...)
drivers/      one module per switch OS: capability -> CLI command(s) + parser
   │  fsos.py   (S5850 / S5850C / S5460C / S8050)
   │  arubaos_switch.py (HPE/Aruba ArubaOS-Switch)
   │  aoscx.py   (HPE Aruba Networking AOS-CX, REST + SSH)
transports/   how commands reach the switch
      rpc.py   JSON-RPC  POST /command-api  (FSOS "service rpc-api")
      rest.py  AOS-CX REST (/rest/v10.08), cert pinning, CLI calls routed to SSH
      ssh.py   interactive SSH CLI (paramiko), driven by the driver's CliProfile
      auto     try the driver's preferred transport, fall back if unavailable
```

* A tool the switch's driver can't answer returns an error naming the platform,
  not fake data. `run_show_command` covers everything else.
* `auto` falls back from RPC to SSH only when RPC is **unavailable**
  (refused / 404 / timeout), never after a 401. Bad credentials aren't retried
  over a second protocol.
* Parsers are best-effort. If one finds nothing in non-empty output, the tool
  returns the raw text with a `parse_warning`, not an empty list.

### Adding another switch OS

1. Create `src/switch_mcp/drivers/<os>.py` with a `SwitchDriver` subclass:
   `platform`, `aliases` (model numbers), `supported_transports`,
   `cli_profile` (prompt regex, paging-off command), `read_verbs`,
   `capabilities()`, and `identity()`.
2. Add it to `_DRIVER_CLASSES` in `drivers/registry.py`.
3. Add parser tests with real CLI captures in `tests/`.

No tool changes are needed.

## Our drivers first, Netmiko for everything else

Every switch gets **our driver if we have one for its OS**, and **Netmiko**
(175+ device types) otherwise.

| Driver | Switches |
|---|---|
| `fsos` | FS.com S5850 / **S5850C** / S5460C / S8050 (Centec-based FSOS) |
| `arubaos-switch` | HPE/Aruba ArubaOS-Switch (ProCurve heritage): 5400R zl2, 3810, 2930F/M, 2540 |
| `aoscx` | HPE Aruba Networking AOS-CX: CX 6000, 6100, 6200F (incl. stacks), 6300 |

Because every switch is in one server, the fleet tools (`find_host`,
`get_topology`, `get_fleet_summary`) work across vendors, e.g. tracing a MAC
from an FS server-rack switch through an Aruba core to a CX closet port.


| A switch is added with... | It gets |
|---|---|
| `--platform arubaos-switch` / `aoscx` / `fsos` (or an alias) | Our driver: every tool, parsers verified on real output |
| `--platform hp_procurve` / `aruba_aoscx` / `fiberstore_fsosv2` (Netmiko's names for OSes we cover) | Still **our** driver |
| `--platform cisco_ios` (any Netmiko type we have no driver for) | `netmiko:cisco_ios`: structured tools parsed with ntc-templates where they cover the OS (table below), CLI tools otherwise |
| `--platform netmiko:hp_procurve` | Netmiko generic, deliberately bypassing our driver |
| `--platform auto` (the default) | Detected over SSH (Netmiko's detection, then our own `show version` signatures for OSes it misses, e.g. FSOS 3.x), then the rule above. `setup add` saves the detected platform; an `auto` entry in the file is detected once per server run with that switch's own login |

A detection failure is an error that tells you to set `--platform`; nothing is
guessed.

### Netmiko-only OSes: structured tools via ntc-templates

For these OSes the structured tools (and so `get_health_summary`, `find_host`,
`get_topology`, `find_problem_ports`) work by parsing the CLI with the
community **ntc-templates** parsers Netmiko installs. Each tool uses one named
template for one command, mapped to the same output as our own drivers.

| Netmiko type | Structured tools |
|---|---|
| `cisco_ios`, `cisco_xe` | version, interfaces, interface detail + counters, LLDP, MAC, ARP, VLANs, routes, port-channels, IP interfaces |
| `cisco_nxos` | the above + environment |
| `arista_eos` | the Cisco IOS set + transceiver DOM |
| `juniper_junos` | version, interfaces, LLDP, MAC, ARP, VLANs, LACP |
| `hp_comware` | version, interfaces, interface detail, LLDP, MAC, ARP, VLANs, routes, IP interfaces |
| `huawei`, `huawei_vrp` | version, interfaces (error counters), interface detail, LLDP, MAC, VLANs, Eth-Trunk |
| `fortinet` | version, interfaces, IP interfaces, ARP, routes |
| `mikrotik_routeros` | version, interfaces, neighbours, bridge MAC table, ARP, routes, IP addresses, VLANs |
| `paloalto_panos` | version, interfaces, IP interfaces, LLDP, MAC, ARP, routes, LACP |
| `ubiquiti_edgeswitch` / `ubiquiti_unifiswitch` | version, VLANs, ARP |
| `ubiquiti_edgerouter` | version, interfaces, IP interfaces, ARP, routes |

These parsers are community-maintained and have been tested here on sample
output, not on live devices. Output in a layout a template doesn't recognise
returns `parse_warning` + the raw text, never an empty list.

Read-only notes for these OSes:

- **FortiGate**: set the console to standard output once (`config system
  console` / `set output standard` / `end`, under `config global` with VDOMs).
  Netmiko would otherwise change it at every login; this server refuses the
  session instead. `run_show_command` accepts only operational `get` commands
  (`get system status`, `get system interface`, `get router info ...`, ...),
  because other `get` paths print configuration. Running config and logs are
  not offered.
- **MikroTik**: `run_show_command` accepts `/<menu> print [detail|terse|...]`
  only, for a fixed list of menus (interfaces, bridge, IP addresses/ARP/routes,
  neighbours, DHCP leases, system resource/identity/health, log).
- **PAN-OS**: config and logs are not offered here (`show config` is refused);
  use the PAN-OS MCP server for those.

`node804-switch-setup detect <name>` runs the same detection read-only against
an added switch and says whether it matches the configured platform.
`node804-switch-setup platforms --netmiko` lists every Netmiko device type.
Read-only rules still apply to Netmiko platforms (`show`; `display` on
Huawei/Comware; `get` on FortiGate; `print` on MikroTik).

### SSH engine (human opt-in)

Our drivers use our own SSH code by default. A human can switch any of them to
Netmiko's session handling, per switch or for all:

```bash
node804-switch-setup add core-b 10.0.0.2 --platform arubaos-switch --ssh-engine netmiko
SWITCH_SSH_ENGINE=netmiko      # all switches with our drivers (per-switch 'native' still wins)
```

`--netmiko-type` overrides the Netmiko device type used (defaults:
`arubaos-switch` uses `hp_procurve`, `aoscx` uses `aruba_aoscx`, `fsos` uses
`fiberstore_fsosv2`). Parsing is the same either way: only the session layer
changes. The Netmiko path keeps our host-key policy (pinned on first use,
changed keys rejected), our per-OS error detection and our timeouts. If
ArubaOS-Switch's screen redraw hides a command's echo, the command is retried
once without the echo check.

Side-by-side on the live fleet (same commands, both engines): AOS-CX and FSOS
3.0 / 3.3 output identical; ArubaOS-Switch identical except an intermittent
missed echo (handled by the retry). Netmiko sessions were 1-2x slower
(Core-1 health summary 16.5 s vs ~9 s).

## Switch-side setup

### AOS-CX (CX 6000 / 6200 / 6300, REST + SSH)

The REST API is on by default on the VRF used for management
(`https-server vrf <vrf>`). Add switches with `--platform aoscx`; set one shared
login for all of them with
`node804-switch-setup defaults --for-platform aoscx --username <u> --password`.

* **REST for structured data, SSH for CLI.** The driver pins API schema
  v10.08 (v10.04 fallback), present on every CX release from 10.08 to 10.16, so
  one parser set covers the fleet. NTP status, running-config and spanning tree
  are read over SSH. Every batch logs in once and always logs out (CX caps
  concurrent REST sessions).
* **Certificates are pinned on first use.** CX ships self-signed certificates
  (`CN=switch`). The first connection stores the switch's certificate in
  `~/.config/switch-mcp/tls_pins/`; a changed certificate fails the TLS
  handshake before credentials are sent. `SWITCH_TLS_PIN_POLICY`: `tofu`
  (default), `strict`, `insecure` (lab only). `SWITCH_TLS_CA` overrides pinning.
* **Zero counters are omitted by the switch.** A port with statistics but no
  `rx_crc_err` has 0 CRC errors; a port with no statistics at all (never up)
  is reported without counters, not as clean.
* **No temperature thresholds or optic DOM readings** are exposed over REST;
  health uses each sensor's and optic's status flags. A module that raises a
  high *and* low alarm for the same reading (third-party copper pigtails
  reporting 0xFFFF) is reported as invalid DOM data, not as an alarm.
* LAG members that are administratively shut are not counted as unbundled.
* The REST/SSH sessions this server opens log a few lines on the switch; those
  are excluded from health log counts.

### ArubaOS-Switch (5400R / 3810 / 2930, SSH)

Nothing to enable beyond SSH (`ip ssh`). Add the switch with
`--platform arubaos-switch` (aliases: `5406rzl2`, `procurve`, `aruba`, ...).

* The account is used at the level it logs in at. Operator covers everything
  except `get_running_config`, which needs manager. Community strings, keys and
  password hashes are redacted from config output.
* Hostnames with spaces and the "Press any key to continue" banner are handled.
* Logs are read for today and yesterday only (`show logging -r <date>`): the
  full buffer can be ~20k lines and take 30 s over SSH.
* Port counters come from the all-ports table (`Errors Rx`, `Drops Tx`) for
  fleet scans, and from `show interfaces <port>` (FCS/CRC, runts, giants,
  discards) for one port. The switch truncates very large numbers in the
  table (`2,527,...`); those are treated as unknown, not as small values.
* ArubaOS-Switch advertises an interface index as its LLDP port ID and the port
  name as the description; topology uses the name so links pair up.

### FSOS (S5850C, RPC API)

```
Switch# configure terminal
Switch(config)# username mcp password <strong-password> privilege 4
Switch(config)# service rpc-api auth-mode basic
Switch(config)# service rpc-api enable
Switch(config)# end
Switch# show services rpc-api
```

The auth-mode change takes effect only after the service restarts or the switch
reboots, so run `service rpc-api disable` then `enable` again. The API listens
on **plain HTTP, port 80** by default, which means HTTP Basic credentials cross
the wire in cleartext. Keep it on the management network/VRF, use a dedicated
low-privilege account, or set `transport: ssh` for that switch. If your firmware
supports HTTPS for the RPC API, set `rpc_scheme: https`. Certificate checks are
then on by default (`SWITCH_TLS_VERIFY`, `SWITCH_TLS_CA`).

SSH works as-is, provided the account can reach privileged EXEC (`#`).

## Installation

Requires Python ≥ 3.13. The package is published on PyPI as
[`node804-switch`](https://pypi.org/project/node804-switch/).

**Option A — uv (recommended).** No install step: `uvx` fetches the package from
PyPI on first run and caches it. Pin the version so upgrades are deliberate:

```bash
uvx --from node804-switch==1.5.0 node804-switch
```

**Option B — pip:**

```bash
pip install node804-switch
```

**Option C — from source (development):**

```bash
git clone https://github.com/Node804/node804-switch-mcp.git
cd node804-switch-mcp
uv sync          # or: pip install -e ".[dev]"
```

Each option provides the `node804-switch` command (the MCP server) and the
`node804-switch-setup` CLI, plus the `switch_mcp` Python module (runnable as
`python -m switch_mcp`). Dependencies, including
[`node804-mcp-toolkit`](https://pypi.org/project/node804-mcp-toolkit/) (shared
RBAC, audit logging, TLS and lean-response utilities) and Netmiko, are pulled in
automatically.

On Windows, a pip/venv install puts the console scripts at
`.venv\Scripts\node804-switch.exe` (and `node804-switch-setup.exe`); on
Linux/macOS at `.venv/bin/node804-switch`. When configuring an MCP host, use the
command's absolute path or run it via `uvx` (see
[Claude Desktop / Claude Code](#claude-desktop--claude-code)).

If `node804-switch-setup` isn't found (the scripts folder isn't on your `PATH`),
the module form works for every subcommand: `python -m switch_mcp.setup`.

## Configuration

Use the setup CLI. Passwords are prompted for and stored in the OS keychain.
They are never accepted as arguments.

```bash
node804-switch-setup defaults --username mcp --password     # shared credential
node804-switch-setup defaults --for-platform aoscx --username cxro --password  # per-platform
node804-switch-setup add core-a 10.0.0.10 --platform s5850c-12xms2c
node804-switch-setup add idf-2  10.0.0.22 --transport ssh
node804-switch-setup test core-a       # live check; records SSH host key on first use
node804-switch-setup list
node804-switch-setup platforms
```

This writes `~/.config/switch-mcp/switches.json`:

```json
{
  "defaults": {"username": "mcp", "platform": "fsos", "transport": "auto"},
  "switches": [
    {"name": "core-a", "host": "10.0.0.10", "platform": "s5850c-12xms2c"},
    {"name": "idf-2", "host": "10.0.0.22", "transport": "ssh"}
  ]
}
```

Adding switches is deliberately **not** an MCP tool. A prompt-injected
"add switch" could point the shared credential at an attacker's host.

Single-switch alternative: set `SWITCH_HOST`, `SWITCH_USERNAME`, `SWITCH_PASSWORD`, and
optionally `SWITCH_PLATFORM` and `SWITCH_TRANSPORT`.

| Env var | Purpose |
|---|---|
| `SWITCH_MODE` | RBAC mode (`read` default; only read tools exist) |
| `SWITCH_AUDIT_LOG` | JSON-lines audit log path |
| `SWITCH_TLS_VERIFY` / `SWITCH_TLS_CA` | TLS for `rpc_scheme: https` |
| `SWITCH_SWITCHES_CONFIG` | Override switches.json path |
| `SWITCH_API_TIMEOUT` | Per-request timeout (s), default 30 |
| `SWITCH_SSH_HOST_KEY_POLICY` | `tofu` (default; changed keys always rejected) / `strict` / `insecure` |
| `SWITCH_TLS_PIN_POLICY` | AOS-CX REST certificates: `tofu` (default) / `strict` / `insecure` |
| `SWITCH_TLS_PIN_DIR` | Pinned certificates (default `~/.config/switch-mcp/tls_pins`) |
| `SWITCH_SSH_ENGINE` | `auto` (default: ours where we have a driver) / `native` / `netmiko` |
| `SWITCH_SSH_KNOWN_HOSTS` | known_hosts path (default `~/.config/switch-mcp/known_hosts`) |

### Claude Desktop / Claude Code

Run it straight from PyPI with `uvx` (pinned):

```json
{
  "mcpServers": {
    "switch": {
      "command": "uvx",
      "args": ["--from", "node804-switch==1.5.0", "node804-switch"],
      "env": { "SWITCH_MODE": "read", "SWITCH_AUDIT_LOG": "C:\\logs\\switch-audit.jsonl" }
    }
  }
}
```

Or point at a pip / venv install:

```json
{
  "mcpServers": {
    "switch": {
      "command": "C:\\path\\to\\.venv\\Scripts\\node804-switch.exe",
      "env": { "SWITCH_MODE": "read", "SWITCH_AUDIT_LOG": "C:\\logs\\switch-audit.jsonl" }
    }
  }
}
```

Configure switches with `node804-switch-setup` before starting the host; it
reads the same `~/.config/switch-mcp/switches.json` whichever way it is run.

## Tools

### Composite diagnostics (start here)

Each composite tool runs several commands in **one** login per switch, parses
and correlates the output on the server, and returns a short answer. On the
test switch each one took 2–5 s and returned 0.2–2 KB. They are built only on
standard capabilities, so they work for any future driver.

| Tool | Answers |
|---|---|
| `get_health_summary` | "Is it OK?" Overall `ok`/`warning`/`critical`, plus environment, port counts, problem ports, degraded LAGs, optic alarms, NTP sync, log error counts |
| `find_problem_ports` | Ports worth attention, worst first: error/CRC/discard/giant counters, half duplex, speed below capability, flaps in the last 24h, DDM alarms, description ≠ LLDP neighbor |
| `get_port_report` | One port end-to-end: state, counters, VLANs, MACs, LLDP neighbor, optic, config section, issues |
| `find_host` | "Where is this IP/MAC?" ARP → MAC table → port on **every** switch. Marks uplinks (LLDP or LAG), returns the edge port, or names the neighbor switch to add |
| `get_fleet_summary` | One row per switch: reachable, model, firmware, uptime, health, ports up, plus a firmware breakdown |
| `get_topology` | Deduplicated LLDP links between switches, plus neighbors seen but not managed |
| `get_temperature_check` | Short-term temperature/fan check per switch: each sensor against its own alarm limit, plus min/max/change and fan cycling over a few minutes (`sample_seconds`). Least headroom first |

### Short sampling, not long-term trending

The MCP samples only over short windows: `find_problem_ports` re-reads
counters after `sample_seconds`, and `get_temperature_check` can keep reading
temperatures and fan speed for a few minutes within one call. Readings from
this server's lifetime (up to 6 h) are kept **in memory only**, so a later
health summary can say "up 2C in the last 30 minutes". Nothing is written to
disk and nothing samples in the background. Long-term trends and alerting
belong in a monitoring system (e.g. SNMP polling), not in the MCP.

Counter readings are kept in memory between calls. A lifetime counter on its
own never raises a warning (these switches run 300+ days without a clear), so
`get_health_summary` lists high ones under `counters_to_recheck`.
`find_problem_ports` takes its own second sample (`sample_seconds`, default
10) and warns only on counters that are **still increasing**
(`+312 in the last 10s`). Jumbo frames counted as "giants" with zero input
errors are not reported. Temperatures are judged against each sensor's own
alarm limit, and log severities are read in both FSOS 3.3 (`-err:`) and 3.0
(`-3:`) formats.

### Single-purpose tools

| Tool | What it returns |
|---|---|
| `server_status` | Mode, TLS, audit, SSH policy, configured switches (no network) |
| `check_connectivity` | Live `show version`, plus which transport answered |
| `list_switches` / `list_platforms` | Registry and supported drivers/capabilities |
| `get_version` | Model, software version, serial, uptime |
| `get_environment` | Fans / PSUs / temperatures, with `healthy` + `alerts` |
| `get_interfaces` | Port status table (filter by `status`, `pattern`) |
| `get_interface_detail` | One port: state, speed, MTU, rates, error/CRC counters |
| `get_vlans` | VLANs with untagged/tagged members |
| `get_mac_table` | MAC table, filtered by `mac` / `interface` / `vlan` |
| `get_lldp_neighbors` | Neighbors per local port |
| `get_transceivers` | Optics + DDM (Tx/Rx dBm, temp, bias), `alarms_only` |
| `get_port_channels` | LAGs, LACP/static, bundled members |
| `get_ip_interfaces` / `get_arp_table` / `get_routes` | L3 state |
| `get_spanning_tree` / `get_ntp_status` / `get_management_ip` | Misc state |
| `get_logs` | Newest N log-buffer lines, with an optional filter |
| `get_running_config` | Running config (per-interface / filtered / line-paged) |
| `run_show_command` | Any read-only command. Only `show …` and `\| include/exclude/begin` filters are allowed |

## Status / caveats

* AOS-CX parsers are **verified over REST against live CX 6200F (ML.10.13,
  2-member stack) and CX 6000 (PL.10.08, PL.10.16)**: identity, ports, counters,
  VLAN membership, MAC, ARP, routes, LLDP, LAGs/LACP, transceivers,
  environment, logs; NTP over SSH. Route next hops are not expanded yet.
* ArubaOS-Switch parsers are **verified over SSH against a live 5406Rzl2 on
  KB.16.01.0007** (system/modules, port status and counters, names, VLAN
  membership, MAC, ARP, IP, routes incl. BGP, LLDP detail, trunks/LACP, fans,
  PSUs, modules, transceiver DDM, logs, NTP, STP). Its chassis did not report
  air temperature (all-zero sensor), so temperature checks are untested there.
* FSOS parsers are **verified over SSH against a live S5850C-12XMS2C on FSOS
  3.3.1.2.2** (version, interfaces, interface detail, VLANs, MAC, LLDP,
  environment, LAGs, IP interfaces, ARP, routes, management IP, logs,
  config, STP, NTP). Not yet checked: transceiver DDM (the test unit had only
  copper 10GBASE-T ports in use) and the JSON-RPC transport (the API was
  disabled on the test unit). Every parser falls back to raw text, so a format
  mismatch shows up as `parse_warning` rather than wrong data.
* The RPC API also offers `format: "json"` for some commands. The transport
  supports it, but the driver uses `text` until JSON output is confirmed on
  real firmware.
* Read-only today. The RPC API can run config commands, so a gated
  `SWITCH_MODE=standard` write surface (port enable/disable, descriptions, VLAN
  membership) is a possible next step.



Formerly `node804-fs-switch` / `fs-switch-mcp`. Old `FS_*` environment
variables still work, and the first run copies `~/.config/fs-switch-mcp` and
the `fs-switch-mcp` keychain entries to the new names.

Part of the Node804 MCP suite; shares
[`node804-mcp-toolkit`](https://pypi.org/project/node804-mcp-toolkit/) for RBAC, TLS, audit, and response
shaping, and mirrors the conventions of `node804-hpe-msa` and `node804-panos-mcp`.


## Development

```bash
pytest
ruff check . && ruff format --check .
mypy src
```

## License

MIT
