"""Driver for FSOS — the Centec-based OS on FS S5850 / S5850C / S5460C / S8050.

Primary target: **S5850C-12XMS2C**. Interfaces are named ``eth-<slot>-<port>``
(``eth-0-1``; breakout ``eth-0-25_1``), LAGs ``agg<N>``, SVIs ``vlan<N>``.

Transports: the JSON-RPC ``service rpc-api`` (preferred — stateless, one HTTP
POST per batch, commands run in privileged EXEC) and SSH as a fallback.

Parsers are written against the output examples in the FS "S5850C and S5460C
Series Switches Configuration Guide". Real firmware can differ in column
widths and labels, so every parser is best-effort: when it finds nothing in
non-empty output, the tool layer returns the raw text alongside a
``parse_warning`` instead of an empty list.
"""

from __future__ import annotations

import re
from typing import Any, Final

from ..config_redact import redact_config
from ..parsing import (
    nonempty_lines,
    parse_fixed_table,
    parse_kv,
    parse_regex_rows,
    snake,
    split_blocks,
    to_number,
)
from ..transports.base import CommandResult
from ..transports.ssh import CliProfile
from .base import (
    ARP,
    ENVIRONMENT,
    INTERFACE_DETAIL,
    INTERFACES,
    INTERFACES_DETAIL,
    IP_INTERFACES,
    LLDP_NEIGHBORS,
    LOGS,
    MAC_TABLE,
    MANAGEMENT_IP,
    NTP,
    PORT_CHANNELS,
    ROUTES,
    RUNNING_CONFIG,
    SPANNING_TREE,
    TRANSCEIVERS,
    VERSION,
    VLANS,
    Capability,
    CapArgs,
    Identity,
    SwitchDriver,
    one,
)

_MAC: Final = r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}"
_IFACE: Final = r"(?:eth-\d+-\d+(?:_\d+)?|agg\d+|vlan\d+|loopback\d+|tunnel\d+|eth-mgmt\d*)"


def _text(results: list[CommandResult]) -> str:
    return "\n".join(r.output for r in results if r.output)


# --- version -----------------------------------------------------------------


def parse_version(results: list[CommandResult], _args: CapArgs | None = None) -> dict[str, Any]:
    text = _text(results)
    out: dict[str, Any] = {}
    for key, value in parse_kv(text).items():
        if value:
            out[key] = value
    # FSOS 3.x prints "Hardware Type is 12XMS2C" / "System serial number is ..."
    for kv in re.finditer(r"(?im)^\s*([A-Za-z][A-Za-z ]{2,40}?)\s+is\s+(\S.*?)\s*$", text):
        key = snake(kv.group(1))
        if "uptime" in key or "running_image" in key or key.startswith("the_current"):
            continue
        out.setdefault(key, kv.group(2))
    m = re.search(r"(?im)^\s*(?:FS|\S+)\s+Software,\s*([^,]+),\s*Version\s+(\S+)", text)
    if m:
        out["model"] = m.group(1).strip()
        out["software_version"] = m.group(2).strip()
    else:
        m = re.search(r"(?im)^(?!.*(?:EPLD|BootRom|Hardware|FPGA)).*\bVersion\s+([\w.()\-]+)", text)
        if m:
            out["software_version"] = m.group(1)
    m = re.search(r"(?im)^\s*(\S+)\s+uptime is\s+(.+?)\s*$", text)
    if m:
        out["hostname"] = m.group(1)
        out["uptime"] = m.group(2)
    m = re.search(r"(?im)running image is\s+(\S+)", text)
    if m:
        out["running_image"] = m.group(1)
    for k in ("system_serial_number", "serial_number", "device_serial_number"):
        if k in out:
            out["serial"] = out[k]
            break
    hw = out.get("hardware_type")
    if hw and "model" not in out:
        out["model"] = hw
    elif hw and isinstance(out.get("model"), str) and hw not in out["model"]:
        # "S5850C" + "12XMS2C" -> "S5850C-12XMS2C"
        out["model"] = f"{out['model']}-{hw}"
    return out


# --- interfaces --------------------------------------------------------------


def parse_interfaces(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = parse_fixed_table(
        _text(results),
        ["Port", "Status", "Duplex", "Speed", "Mode", "Type", "Description"],
        keys=["name", "status", "duplex", "speed", "mode", "type", "description"],
    )
    for row in rows:
        row["up"] = row.get("status", "").lower() == "up"
    return rows


_DETAIL_PATTERNS: Final[list[tuple[str, re.Pattern[str]]]] = [
    ("state", re.compile(r"(?i)Interface current state:\s*(.+)")),
    ("state", re.compile(r"(?i)^\s*\S+ is (.+?), line protocol is (\S+)")),
    ("description", re.compile(r"(?i)^\s*Description:\s*(.+)")),
    ("hardware", re.compile(r"(?i)Hardware is ([^,]+)")),
    ("mac", re.compile(rf"(?i)address is ({_MAC})")),
    ("speed", re.compile(r"(?i)Speed\s*-\s*([^,]+)")),
    ("duplex", re.compile(r"(?i)Duplex\s*-\s*([^,]+)")),
    ("media_type", re.compile(r"(?i)Media type is\s*(\S+)")),
    ("max_frame_size", re.compile(r"(?i)Maximum Frame Size is\s*(\d+)")),
    ("bandwidth", re.compile(r"(?i)Bandwidth\s+(\d+\s*\S+)")),
    ("input_rate", re.compile(r"(?i)input rate\s+(.+)")),
    ("output_rate", re.compile(r"(?i)output rate\s+(.+)")),
    ("last_up", re.compile(r"(?i)Last up time(?:\(UTC\))?:\s*(\S.*)")),
    ("last_down", re.compile(r"(?i)Last down time(?:\(UTC\))?:\s*(\S.*)")),
    ("system_time", re.compile(r"(?i)Current system time(?:\(UTC\))?:\s*(\S.*)")),
]

# FSOS counter label -> standard name used by the OS-agnostic diagnostics.
_STD_COUNTERS: Final[dict[str, str]] = {
    "in_packets_input": "in_packets",
    "in_input_errors": "in_errors",
    "in_crc": "in_crc",
    "in_giants": "in_giants",
    "in_runts": "in_runts",
    "out_packets_output": "out_packets",
    "out_output_errors": "out_errors",
    "out_output_discard": "out_discards",
    "in_input_discard": "in_discards",
}
_RATE_RE: Final = re.compile(r"(\d+)\s*bits/sec")
_SPEED_RE: Final = re.compile(r"(?i)^(\d+(?:\.\d+)?)\s*([GM])b/s")


def _speed_mbps(speed: str | None) -> int | None:
    m = _SPEED_RE.match(speed or "")
    if not m:
        return None
    value = float(m.group(1))
    return int(value * 1000 if m.group(2).upper() == "G" else value)


_COUNTER_RE: Final = re.compile(r"(\d+)\s+([A-Za-z][A-Za-z \-]*?)\s*(?=,|$)")


def parse_interface_detail(results: list[CommandResult], args: CapArgs) -> dict[str, Any]:
    text = _text(results)
    out: dict[str, Any] = {"name": args.get("interface")}
    for key, pat in _DETAIL_PATTERNS:
        if key in out:
            continue
        m = pat.search(text) if not pat.pattern.startswith("(?i)^") else _search_lines(pat, text)
        if m:
            out[key] = (
                m.group(1).strip()
                if m.lastindex == 1
                else " / ".join(g.strip() for g in m.groups() if g)
            )
    counters: dict[str, int] = {}
    direction = "in"
    seen_counters = False
    for line in text.splitlines():
        low = line.lower()
        if "packets input" in low:
            direction, seen_counters = "in", True
        elif "packets output" in low:
            direction, seen_counters = "out", True
        if not seen_counters or "rate" in low:
            continue
        for num, label in _COUNTER_RE.findall(line):
            counters[f"{direction}_{snake(label)}"] = int(num)
    if counters:
        out["counters"] = counters
        out["std_counters"] = {
            std: counters[raw] for raw, std in _STD_COUNTERS.items() if raw in counters
        }
    for key in ("last_up", "last_down"):
        if out.get(key) in ("-", ""):
            out.pop(key)
    mbps = _speed_mbps(out.get("speed"))
    if mbps is not None:
        out["speed_mbps"] = mbps
    for key in ("input_rate", "output_rate"):
        rm = _RATE_RE.search(str(out.get(key, "")))
        if rm:
            out[f"{key}_bps"] = int(rm.group(1))
    if "state" in out:
        out["up"] = str(out["state"]).upper().startswith("UP")
    return out if len(out) > 1 else {}


_IFACE_BLOCK_RE: Final = re.compile(r"^Interface\s+(\S+)\s*$")


def parse_all_interface_detail(
    results: list[CommandResult], _args: CapArgs
) -> list[dict[str, Any]]:
    """``show interface`` (every port) -> one detail dict per interface."""
    rows: list[dict[str, Any]] = []
    for m, block in split_blocks(_text(results), _IFACE_BLOCK_RE):
        name = m.group(1)
        detail = parse_interface_detail(
            [CommandResult(command="show interface", output=block)], {"interface": name}
        )
        if detail:
            rows.append(detail)
    return rows


def _search_lines(pat: re.Pattern[str], text: str) -> re.Match[str] | None:
    for line in text.splitlines():
        m = pat.search(line)
        if m:
            return m
    return None


# --- vlans ---------------------------------------------------------------------

_VLAN_ROW_RE: Final = re.compile(r"^\s*(\d{1,4})\s+(\S+)\s+([A-Za-z]+)\s+(\S+)\s*(.*)$")
_MEMBER_RE: Final = re.compile(r"(\S+?)\(([ut])\)")


def parse_vlans(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _text(results).splitlines():
        m = _VLAN_ROW_RE.match(line)
        if m and not line.lstrip().startswith("VLAN"):
            current = {
                "vlan_id": int(m.group(1)),
                "name": m.group(2),
                "state": m.group(3),
                "stp_id": m.group(4),
                "untagged": [],
                "tagged": [],
            }
            rows.append(current)
            _add_members(current, m.group(5))
        elif current is not None and _MEMBER_RE.search(line):
            _add_members(current, line)
    return rows


def _add_members(row: dict[str, Any], text: str) -> None:
    for port, tag in _MEMBER_RE.findall(text):
        row["untagged" if tag == "u" else "tagged"].append(port)


# --- mac table -------------------------------------------------------------------

_MAC_ROW_RE: Final = re.compile(
    # Port may carry an entry flag: agg1(MI) = MLAG input, (MO) MLAG output,
    # (M) MLAG, (*) security, (E/EI/EO) EVPN. Split it into 'flags'.
    rf"^\s*(?P<vlan>\d{{1,4}})\s+(?P<mac>{_MAC})\s+(?P<type>\S+)\s+"
    r"(?P<port>[^\s(]+)(?:\((?P<flags>[^)]*)\))?"
)


def build_mac_table(args: CapArgs) -> list[str]:
    cmd = "show mac address-table"
    if args.get("mac"):
        cmd += f" address {args['mac']}"
    elif args.get("interface"):
        cmd += f" interface {args['interface']}"
    elif args.get("vlan") is not None:
        cmd += f" vlan {args['vlan']}"
    return [cmd]


def parse_mac_table(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows = parse_regex_rows(_text(results), _MAC_ROW_RE, convert={"vlan": int})
    for row in rows:
        if not row.get("flags"):
            row.pop("flags", None)
    return rows


# --- lldp ---------------------------------------------------------------------------

_LLDP_PORT_RE: Final = re.compile(r"(?i)Remote LLDP Information of port\s+(\S+)")


def parse_lldp(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for m, block in split_blocks(_text(results), _LLDP_PORT_RE):
        parts = re.split(r"(?im)^\s*(?=Neighbor Index\s*:)", block)
        for part in parts:
            kv = parse_kv(part)
            if not kv.get("chassis_id") and not kv.get("port_id"):
                continue
            row: dict[str, Any] = {"local_port": m.group(1)}
            row.update({k: v for k, v in kv.items() if v})
            if "system_name" not in row:
                row["system_name"] = row.get("chassis_id", "")
            rows.append(row)
    return rows


# --- transceivers -------------------------------------------------------------------

_XCVR_INFO_RE: Final = re.compile(r"(?i)^\s*Port\s+(\S+)\s+transceiver info:?")
_DDM_SECTIONS: Final[list[tuple[str, str]]] = [
    ("Temperature", "temperature_c"),
    ("Voltage", "voltage_v"),
    ("Current", "current_ma"),
    ("Transmit Power", "tx_power_dbm"),
    ("Receive Power", "rx_power_dbm"),
]
_FLAGS: Final = {"++": "high_alarm", "+": "high_warning", "-": "low_warning", "--": "low_alarm"}
_NUM_RE: Final = re.compile(r"^-?\d+(?:\.\d+)?$")
_INFO_KEYS: Final = {
    "transceiver_type": "type",
    "transceiver_vendor_name": "vendor",
    "transceiver_pn": "part_number",
    "transceiver_s_n": "serial",
    "transceiver_output_wavelength": "wavelength",
}


def parse_transceivers(results: list[CommandResult], args: CapArgs) -> list[dict[str, Any]]:
    text = _text(results)
    ports: dict[str, dict[str, Any]] = {}

    def port(name: str) -> dict[str, Any]:
        return ports.setdefault(name, {"interface": name})

    for m, block in split_blocks(text, _XCVR_INFO_RE):
        p = port(m.group(1))
        for key, value in parse_kv(block.split("----")[0]).items():
            if key in _INFO_KEYS and value:
                p[_INFO_KEYS[key]] = value

    section: str | None = None
    for line in text.splitlines():
        for label, key in _DDM_SECTIONS:
            if re.search(rf"(?i)^\s*(Optical\s+)?{label}\b", line) or re.search(
                rf"(?i)\b{label}\s+Threshold", line
            ):
                section = key
                break
        if section is None:
            continue
        tokens = line.split()
        if len(tokens) < 3 or not re.match(_IFACE, tokens[0]) or not _NUM_RE.match(tokens[1]):
            continue
        reading = to_number(tokens[1])
        rest = tokens[2:]
        flag = None
        if rest and rest[0] in _FLAGS:
            flag = _FLAGS[rest[0]]
            rest = rest[1:]
        thresholds = [to_number(t) for t in rest[:4]]
        p = port(tokens[0])
        p.setdefault("ddm", {})[section] = reading
        if thresholds:
            p.setdefault("thresholds", {})[section] = dict(
                zip(["high_alarm", "high_warn", "low_warn", "low_alarm"], thresholds, strict=False)
            )
        if flag:
            p.setdefault("alarms", []).append(f"{section}:{flag}")

    rows = list(ports.values())
    want = args.get("interface")
    if want:
        rows = [r for r in rows if r["interface"] == want]
    return rows


# --- environment ------------------------------------------------------------------------

_ENV_SECTION_RE: Final = re.compile(r"^\s*([A-Za-z][A-Za-z ]*(?:\([^)]*\))?)\s*:\s*$")
_BAD_VALUE_RE: Final = re.compile(r"(?i)^(fail\w*|alarm|abnormal|bad|error|fault\w*|critical)$")


def parse_environment(results: list[CommandResult], _args: CapArgs) -> dict[str, Any]:
    text = _text(results)
    sections: dict[str, list[dict[str, str]]] = {}
    alerts: list[str] = []
    name: str | None = None
    header: list[str] | None = None
    for line in text.splitlines():
        if not line.strip() or re.match(r"^\s*[-=]{3,}", line):
            continue
        sm = _ENV_SECTION_RE.match(line)
        if sm:
            name, header = snake(re.sub(r"\(.*?\)", "", sm.group(1))), None
            sections.setdefault(name, [])
            continue
        if name is None:
            continue
        tokens = line.split()
        if header is None:
            header = [snake(t) for t in tokens]
            continue
        if len(tokens) != len(header):
            # A second header inside the same section (e.g. fan tray vs fan rows).
            if not any(_NUM_RE.match(t) or "-" in t for t in tokens[:1]):
                header = [snake(t) for t in tokens]
            continue
        row = dict(zip(header, tokens, strict=True))
        sections[name].append(row)
        for col, val in row.items():
            if _BAD_VALUE_RE.match(val) or (col == "alert" and val.upper() == "YES"):
                alerts.append(f"{name}[{tokens[0]}].{col}={val}")
    sections = {k: v for k, v in sections.items() if v}
    if not sections:
        return {}
    return {"healthy": not alerts, "alerts": alerts, **sections}


# --- port channels -----------------------------------------------------------------------

_AGG_ROW_RE: Final = re.compile(r"^\s*(agg\d+)\(([A-Za-z]*)\)\s+(\S+)\s+(\S+)\s*(.*)$")
_AGG_MEMBER_RE: Final = re.compile(r"(eth-[\d_\-]+)\(([A-Za-z]*)\)")


def parse_port_channels(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _text(results).splitlines():
        m = _AGG_ROW_RE.match(line)
        if m:
            current = {
                "name": m.group(1),
                "flags": m.group(2),
                "mode": m.group(3),
                "protocol": m.group(4),
                "members": [],
            }
            rows.append(current)
            line = m.group(5)
        elif current is None:
            continue
        for port, flags in _AGG_MEMBER_RE.findall(line):
            current["members"].append({"port": port, "flags": flags, "bundled": "B" in flags})
    for row in rows:
        row["up"] = "U" in row["flags"]
        row["bundled_count"] = sum(1 for mbr in row["members"] if mbr["bundled"])
    return rows


# --- L3 ---------------------------------------------------------------------------------

_IP_BRIEF_RE: Final = re.compile(
    r"^\s*(?P<name>(?!Interface\b)\S+)\s+(?P<ip_address>\S+)\s+"
    r"(?P<status>admin(?:istratively)? down|\S+)\s+(?P<protocol>\S+)\s*$"
)
_ARP_RE: Final = re.compile(
    rf"^\s*Internet\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<age>\S+)\s+(?P<mac>{_MAC}|Incomplete)\s+(?P<interface>\S+)(?:\s+(?P<type>[A-Z]{{1,2}})\b)?",
    re.IGNORECASE,
)
_ROUTE_RE: Final = re.compile(
    r"^(?P<code>[A-Za-z*>][A-Za-z0-9*> ]{0,7}?)\s+(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+)\s+(?P<rest>.*)$"
)
_NH_RE: Final = re.compile(
    r"(?:\[(?P<ad>\d+)/(?P<metric>\d+)\]\s*)?via\s+(?P<nh>[\d.]+)(?:,\s*(?P<if>[\w\-.]+))?"
)


def parse_ip_interfaces(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    return parse_regex_rows(_text(results), _IP_BRIEF_RE)


def parse_arp(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    return parse_regex_rows(_text(results), _ARP_RE)


def parse_routes(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _text(results).splitlines():
        m = _ROUTE_RE.match(line)
        if m:
            rest = m.group("rest")
            current = {
                "code": m.group("code").strip(),
                "prefix": m.group("prefix"),
                "next_hops": [],
            }
            dc = re.search(r"directly connected,\s*(\S+)", rest)
            if dc:
                current["connected"] = dc.group(1)
            lo = re.search(r"is in local loopback,\s*(\S+)", rest)
            if lo:
                current["local"] = lo.group(1)
            rows.append(current)
        elif current is None or "via" not in line:
            continue
        else:
            rest = line
        for nh in _NH_RE.finditer(rest):
            hop: dict[str, Any] = {"via": nh.group("nh")}
            if nh.group("if"):
                hop["interface"] = nh.group("if")
            if nh.group("ad"):
                hop["distance"], hop["metric"] = int(nh.group("ad")), int(nh.group("metric"))
            current["next_hops"].append(hop)
    return rows


# --- text-ish ---------------------------------------------------------------------------


def build_running_config(args: CapArgs) -> list[str]:
    if args.get("interface"):
        return [f"show running-config interface {args['interface']}"]
    return ["show running-config"]


def parse_running_config(results: list[CommandResult], _args: CapArgs) -> str:
    return redact_config(_text(results))


def parse_logs(results: list[CommandResult], args: CapArgs) -> str:
    lines = nonempty_lines(_text(results))
    # Drop the logging-configuration preamble if the buffer command prints it.
    n = int(args.get("lines") or 50)
    return "\n".join(lines[-n:])


def parse_management_ip(results: list[CommandResult], _args: CapArgs) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for line in _text(results).splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            key = snake(k)
            if "ipv6" in key:
                key = key.replace("management_ipv6_address_is", "ipv6_address")
            key = key.replace("management_ip_address_is", "ip_address")
            if key in out:
                key = f"{key}_v6"
            out[key] = v.strip()
    return out


_DETAIL_LEAN: Final = (
    "name",
    "state",
    "up",
    "description",
    "mac",
    "speed",
    "duplex",
    "media_type",
    "max_frame_size",
    "input_rate",
    "output_rate",
    "last_up",
    "last_down",
    "counters",
)


class FsosDriver(SwitchDriver):
    """FSOS (Centec-based) — S5850, S5850C, S5460C, S8050, S5800 families."""

    platform = "fsos"
    display_name = "FSOS (Centec-based) — S5850 / S5850C / S5460C / S8050"
    aliases = (
        "s5850c",
        "s5850c-12xms2c",
        "s5850",
        "s5460c",
        "s8050",
        "s5800",
        "centec",
        "cnos",
        "fiberstore_fsos",
        "fiberstore_fsosv2",
        "centec_os",
    )
    netmiko_device_type = "fiberstore_fsosv2"
    models = ("S5850C-12XMS2C", "S5850 series", "S5460C series", "S8050 series")
    supported_transports = ("rpc", "ssh")
    default_transport = "rpc"
    cli_profile = CliProfile(
        prompt_re=re.compile(r"^[\w.\-]+(?:\([\w\-/]+\))?\s?[#>]\s*$"),
        setup_commands=("terminal length 0",),
    )
    interface_re = re.compile(rf"^{_IFACE}$")
    # 'show ntp associations' makes FSOS 3.3 log "ntpdc-err: ***getresponse res=0".
    self_noise_log_re = re.compile(r"ntpdc-err: \*+getresponse")
    notes = (
        "Enable the API on the switch: 'username <u> password <p> privilege 4', "
        "'service rpc-api auth-mode basic', 'service rpc-api enable' (auth mode needs a "
        "service restart/reboot). The RPC API is plain HTTP on port 80 by default — "
        "Basic auth crosses the wire in cleartext, so keep it on a management VLAN or "
        "use transport 'ssh'."
    )

    def capabilities(self) -> dict[str, Capability]:
        return {
            VERSION: Capability(
                VERSION,
                "single",
                one("show version"),
                parse_version,
                lean_fields=(
                    "hostname",
                    "model",
                    "software_version",
                    "serial",
                    "uptime",
                    "hardware_version",
                    "running_image",
                    "bootrom_version",
                    "epld_version",
                ),
            ),
            INTERFACES: Capability(
                INTERFACES,
                "list",
                one("show interface status"),
                parse_interfaces,
                lean_fields=("name", "status", "speed", "duplex", "mode", "type", "description"),
            ),
            INTERFACE_DETAIL: Capability(
                INTERFACE_DETAIL,
                "single",
                lambda a: [f"show interface {a['interface']}"],
                parse_interface_detail,
                lean_fields=_DETAIL_LEAN,
            ),
            INTERFACES_DETAIL: Capability(
                INTERFACES_DETAIL,
                "list",
                one("show interface"),
                parse_all_interface_detail,
                lean_fields=_DETAIL_LEAN,
            ),
            VLANS: Capability(
                VLANS,
                "list",
                one("show vlan brief"),
                parse_vlans,
                lean_fields=("vlan_id", "name", "state", "untagged", "tagged"),
            ),
            MAC_TABLE: Capability(
                MAC_TABLE,
                "list",
                build_mac_table,
                parse_mac_table,
                name_field="port",
                header_re=re.compile(r"Vlan\s+Mac Address\s+Type\s+Ports"),
            ),
            LLDP_NEIGHBORS: Capability(
                LLDP_NEIGHBORS,
                "list",
                one("show lldp neighbor"),
                parse_lldp,
                name_field="system_name",
                lean_fields=(
                    "local_port",
                    "system_name",
                    "port_id",
                    "port_description",
                    "chassis_id",
                    "management_address",
                    "system_capabilities",
                ),
            ),
            TRANSCEIVERS: Capability(
                TRANSCEIVERS,
                "list",
                one("show transceiver detail"),
                parse_transceivers,
                name_field="interface",
                lean_fields=(
                    "interface",
                    "type",
                    "vendor",
                    "part_number",
                    "serial",
                    "wavelength",
                    "ddm",
                    "alarms",
                ),
            ),
            ENVIRONMENT: Capability(
                ENVIRONMENT, "single", one("show environment"), parse_environment
            ),
            PORT_CHANNELS: Capability(
                PORT_CHANNELS,
                "list",
                one("show channel-group summary"),
                parse_port_channels,
                header_re=re.compile(r"Aggregator Name\s+Mode\s+Protocol"),
            ),
            SPANNING_TREE: Capability(SPANNING_TREE, "text", one("show spanning-tree")),
            IP_INTERFACES: Capability(
                IP_INTERFACES,
                "list",
                one("show ip interface brief"),
                parse_ip_interfaces,
            ),
            ARP: Capability(
                ARP,
                "list",
                one("show ip arp"),
                parse_arp,
                name_field="ip",
                header_re=re.compile(r"Protocol\s+Address\s+Age"),
            ),
            ROUTES: Capability(
                ROUTES,
                "list",
                one("show ip route"),
                parse_routes,
                name_field="prefix",
            ),
            LOGS: Capability(LOGS, "text", one("show logging buffer"), parse_logs),
            RUNNING_CONFIG: Capability(
                RUNNING_CONFIG, "text", build_running_config, parse_running_config
            ),
            NTP: Capability(NTP, "text", one("show ntp associations")),
            MANAGEMENT_IP: Capability(
                MANAGEMENT_IP,
                "single",
                one("show management ip address"),
                parse_management_ip,
            ),
        }

    def identity(self, results: list[CommandResult]) -> Identity:
        v = parse_version(results)
        return Identity(
            hostname=v.get("hostname"),
            model=v.get("model"),
            software_version=v.get("software_version"),
            serial=v.get("serial"),
            uptime=v.get("uptime"),
        )


__all__ = ["FsosDriver"]
