# Structured tools for Netmiko-only switches (ntc-templates)

**Milestone:** 1.5.0 · **Labels:** enhancement, netmiko

## Problem

A switch with no driver of ours falls back to the generic Netmiko platform
(`netmiko:<device_type>`, e.g. `netmiko:cisco_ios`). That driver offers only
`get_version` (raw text) and `run_show_command`. Every other tool returns
"not supported on platform netmiko:…". The fleet-wide composite tools
(`get_health_summary`, `find_host`, `get_topology`, `find_problem_ports`,
`get_fleet_summary`) therefore skip these switches. `find_host` can't trace a
MAC through a Cisco or Arista access switch, and `get_topology` leaves out
their links.

## Proposal

Netmiko already installs **ntc-templates** (TextFSM). Version 9.4 ships 971
community-maintained parsers for 58 platforms. Use them to answer our standard
capabilities on the most common switch OSes. Each parsed row is mapped into the
same output format our own drivers return, so the analysis code and the
composite tools work unchanged.

### Design

- **A hand-checked command table, not ntc-templates' index lookup.** The
  index matches commands by prefix. On `huawei_vrp`, for example,
  `display arp`, `display ip routing-table` and `display logbuffer` all resolve
  to the `dir` (file listing) parser. Each `(platform, capability)` entry
  therefore names the exact CLI command **and** the exact template file. We
  parse with that file directly.
- **A capability is offered only when its template file exists** in the
  installed ntc-templates. An ntc-templates upgrade that drops or renames a
  template removes the capability. It never produces a wrong parse.
- **No empty result presented as real.** The existing rule applies: non-empty
  output that parses to zero rows returns `parse_warning` plus the raw text.
- **Interface names are normalised per OS family** (`Gi1/0/1` ↔
  `GigabitEthernet1/0/1`, `Et1` ↔ `Ethernet1`, `GE` ↔ `GigabitEthernet`, …).
  Tables that use short forms (status, MAC, LLDP) then join with tables that
  use long forms (interface detail). Joining them is how health checks and
  `find_host` connect a port to its neighbour.
- **Netmiko device-type aliases** map to ntc-templates platform names
  (`cisco_xe` → `cisco_ios`, `huawei` → `huawei_vrp`, …).
- **Text capabilities** (running-config, logs, NTP, spanning tree) use each
  OS's standard command. The running config passes through the shared
  `redact_config` like every other driver. Any other Netmiko device type gets
  the generic `show running-config` / `display current-configuration` and log
  commands.
- **Data that no template provides is not guessed:** temperatures, PSUs and
  DOM optics on most platforms. Those tools keep saying "not supported".

### Coverage

Text tools (running config, logs, NTP, spanning tree) are listed where offered.

| Platform (Netmiko types) | Structured capabilities |
|---|---|
| `cisco_ios`, `cisco_xe` | version, interfaces, interface detail + counters, LLDP, MAC, ARP, VLANs, routes, port-channels, IP interfaces |
| `cisco_nxos` | the above + environment (temperatures with thresholds, fans, PSUs) |
| `arista_eos` | the Cisco IOS set + transceiver DOM |
| `juniper_junos` | version, interfaces, LLDP, MAC, ARP, VLANs, LACP |
| `hp_comware` | version, interfaces, interface detail, LLDP, MAC, ARP, VLANs, routes, IP interfaces (no link-aggregation: the template has no member state) |
| `huawei`, `huawei_vrp`, `huawei_vrpv8` | version, interfaces (with error counters), interface detail, LLDP, MAC, VLANs, Eth-Trunk |
| `fortinet` (FortiGate) | version, interfaces, IP interfaces, ARP, routes. Read verb `get`; no running config (it holds private keys) and no logs (needs `execute`) |
| `mikrotik_routeros` | version, interfaces, neighbours (MNDP/LLDP/CDP), bridge MAC table, ARP, routes, IP addresses, VLANs, `/export` (redacted), log |
| `paloalto_panos` | version, interfaces, IP interfaces, LLDP, MAC, ARP, routes, LACP. No config or logs: use the PAN-OS MCP |
| `ubiquiti_edgeswitch`, `ubiquiti_edge`, `ubiquiti_unifiswitch` | version, VLANs, ARP |
| `ubiquiti_edgerouter` | version, interfaces, IP interfaces, ARP, routes |

### Read-only on every new OS

- **FortiGate.** Netmiko's FortiGate session turns paging off by writing
  `config system console` / `set output standard` and restores it at logout.
  That is a configuration change. Our FortiGate session never sends it: if the
  console output is `more`, the connection is refused with the one-time setting
  for the operator to apply. `run_show_command` allows only a fixed list of
  operational `get` commands, since other `get` paths print configuration.
- **MikroTik RouterOS.** Commands are menu paths. Only
  `/<menu> print [detail|terse|brief|without-paging]` is allowed, and only for
  a fixed list of menus (interfaces, bridge, IP/IPv6 addresses, ARP, routes,
  neighbours, DHCP leases, system resource/identity/health, log): no `set`,
  `add`, `remove`, `export`, `where` filters, or `;`. A secret-menu deny list
  (PPP secrets, WireGuard, Wi-Fi, SNMP, IPsec, RADIUS, certificates, files)
  stays as a second check.
- **PEM private keys** in any output are masked as a whole block.
- **PAN-OS.** `show config ...` is refused through this server.
- **Redaction** also covers Comware/Huawei `cipher`/`irreversible-cipher`/
  `simple`/`hash` values, FortiOS `ENC` values, `passwd`/`psksecret`, Junos
  `authentication-key`, and RouterOS `password=`/`secret=`/`*-key=`.

### Acceptance criteria

- [ ] `list_platforms` / `server_status` show the structured capabilities for a
      covered Netmiko type, and say the parsers come from ntc-templates.
- [ ] `get_health_summary`, `find_host`, `get_topology` and
      `find_problem_ports` include covered Netmiko switches.
- [ ] Every table entry's template file exists and declares the fields the
      mapper reads (a test fails when an ntc-templates upgrade drifts).
- [ ] Mapping tests run on sample output for every covered platform.
- [ ] Unparseable output returns `parse_warning` + raw, never `items: []`.
- [ ] Running config is redacted (Cisco `secret 5/8/9`, `password 7`, SNMP
      communities, Junos `encrypted-password`, Huawei `cipher` /
      `irreversible-cipher`, Comware `hash`/`simple`, FortiOS `ENC`, RouterOS
      `password=`/`secret=`).
- [ ] No session writes configuration (FortiGate console paging refused, not
      changed); RouterOS accepts only `print` commands.
- [ ] README documents the coverage and that it is community-parser based.

### Out of scope / follow-ups

- Live verification against real Cisco/Arista/Juniper/Comware/Huawei/
  FortiGate/MikroTik/PAN-OS/Ubiquiti devices. This fleet has none of them on
  this server, so 1.5.0 is tested on sample output only.
- UniFi/EdgeSwitch interfaces, LLDP and MAC table: ntc-templates has no
  parsers for them yet.
- Genie/pyATS (mostly Cisco-only and doesn't run on Windows) and TTP (we would
  write every parser ourselves).
