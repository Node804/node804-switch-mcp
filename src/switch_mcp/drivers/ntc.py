"""Structured capabilities for Netmiko-only switches, parsed by ntc-templates.

Netmiko installs ntc-templates (community TextFSM parsers). For the common
switch OSes below, this module answers our standard capabilities by running one
command, parsing it with one named template, and mapping the rows into the same
shapes our own drivers return. The analysis code and composite tools
(health summary, find_host, topology) then work unchanged.

Rules:

* **Exact templates, never index lookup.** ntc-templates' index matches commands
  by prefix (on huawei_vrp, ``display arp`` resolves to the ``dir`` parser), so
  every entry names its command *and* its template file and we parse with that
  file directly.
* **Only what a template provides.** A capability is offered when its template
  exists in the installed ntc-templates; nothing is inferred beyond the parsed
  fields (most platforms get no environment or optics data).
* **No confident empties.** Non-empty output that parses to no rows reaches the
  tool layer as ``parse_warning`` + raw (run_capability's rule).
"""

from __future__ import annotations

import io
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, Final

from ..analysis import normalize_mac
from ..config_redact import redact_config
from ..transports.base import CommandResult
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
)

Row = dict[str, Any]


# --- templates ------------------------------------------------------------------------


@cache
def template_dir() -> Path | None:
    try:
        import ntc_templates
    except ImportError:  # pragma: no cover - netmiko depends on it
        return None
    path = Path(ntc_templates.__file__).parent / "templates"
    return path if path.is_dir() else None


def template_exists(name: str) -> bool:
    d = template_dir()
    return d is not None and (d / name).is_file()


@cache
def _template_text(name: str) -> str:
    d = template_dir()
    assert d is not None
    return (d / name).read_text(encoding="utf-8")


def template_values(name: str) -> set[str]:
    """Value names a template declares (lower case)."""
    return {
        m.group(1).lower()
        for m in re.finditer(r"(?m)^Value\s+(?:[\w,]+\s+)?([A-Z_0-9]+)\s+\(", _template_text(name))
    }


def parse_with(template: str, text: str) -> list[Row]:
    """Parse ``text`` with one ntc template -> rows with lower-case keys."""
    import textfsm

    fsm = textfsm.TextFSM(io.StringIO(_template_text(template)))
    header = [h.lower() for h in fsm.header]
    return [dict(zip(header, rec, strict=True)) for rec in fsm.ParseText(text)]


# --- interface names ------------------------------------------------------------------

# Abbreviation (lower case) -> the OS's full form. Status / MAC / LLDP tables use
# short names, interface detail uses long ones; one form makes them join.
_CISCO: Final = {
    "gi": "GigabitEthernet", "gigabitethernet": "GigabitEthernet",
    "te": "TenGigabitEthernet", "tengigabitethernet": "TenGigabitEthernet",
    "fa": "FastEthernet", "fastethernet": "FastEthernet",
    "tw": "TwoGigabitEthernet", "twogigabitethernet": "TwoGigabitEthernet",
    "twe": "TwentyFiveGigE", "twentyfivegige": "TwentyFiveGigE",
    "fi": "FiveGigabitEthernet", "fivegigabitethernet": "FiveGigabitEthernet",
    "fo": "FortyGigabitEthernet", "fortygigabitethernet": "FortyGigabitEthernet",
    "hu": "HundredGigE", "hundredgige": "HundredGigE",
    "ap": "AppGigabitEthernet", "appgigabitethernet": "AppGigabitEthernet",
    "po": "Port-channel", "port-channel": "Port-channel",
    "vl": "Vlan", "vlan": "Vlan", "lo": "Loopback", "loopback": "Loopback",
}  # fmt: skip
_NXOS: Final = {
    "eth": "Ethernet", "ethernet": "Ethernet", "po": "port-channel",
    "port-channel": "port-channel", "lo": "loopback", "loopback": "loopback",
    "vlan": "Vlan", "mgmt": "mgmt",
}  # fmt: skip
_EOS: Final = {
    "et": "Ethernet", "eth": "Ethernet", "ethernet": "Ethernet",
    "po": "Port-Channel", "port-channel": "Port-Channel",
    "ma": "Management", "management": "Management", "vl": "Vlan", "vlan": "Vlan",
    "lo": "Loopback", "loopback": "Loopback",
}  # fmt: skip
_COMWARE: Final = {
    "ge": "GigabitEthernet", "gigabitethernet": "GigabitEthernet",
    "xge": "Ten-GigabitEthernet", "ten-gigabitethernet": "Ten-GigabitEthernet",
    "wge": "Twenty-FiveGigE", "twenty-fivegige": "Twenty-FiveGigE",
    "fge": "FortyGigE", "fortygige": "FortyGigE", "hge": "HundredGigE", "hundredgige": "HundredGigE",
    "mge": "M-GigabitEthernet", "m-gigabitethernet": "M-GigabitEthernet",
    "bagg": "Bridge-Aggregation", "bridge-aggregation": "Bridge-Aggregation",
    "rage": "Route-Aggregation", "route-aggregation": "Route-Aggregation",
    "vlan": "Vlan-interface", "vlan-interface": "Vlan-interface",
}  # fmt: skip
_HUAWEI: Final = {
    "ge": "GigabitEthernet", "gigabitethernet": "GigabitEthernet",
    "xge": "XGigabitEthernet", "xgigabitethernet": "XGigabitEthernet",
    "eth-trunk": "Eth-Trunk", "meth": "MEth", "vlanif": "Vlanif",
}  # fmt: skip
_IF_SPLIT_RE: Final = re.compile(r"^(\d*[A-Za-z][A-Za-z\-]*?)\s*(\d[\w/.:\-]*)$")


@dataclass(frozen=True)
class Family:
    name: str
    verb: str
    ifnames: dict[str, str]
    strip_unit: bool = False
    """Junos: MAC / LLDP / VLAN tables name the logical unit (ge-0/0/1.0)."""


def canon_if(name: Any, fam: Family) -> str:
    raw = str(name or "").strip().strip("*")
    if fam.strip_unit:
        raw = re.sub(r"\.\d+$", "", raw)
    m = _IF_SPLIT_RE.match(raw)
    if not m or not fam.ifnames:
        return raw
    full = fam.ifnames.get(m.group(1).lower())
    return f"{full}{m.group(2)}" if full else raw


# --- field helpers -------------------------------------------------------------------


def _first(row: Row, *keys: str) -> str:
    """First non-empty value among ``keys`` (a list field -> its first item)."""
    for k in keys:
        v = row.get(k)
        if isinstance(v, list):
            v = next((x for x in v if x), "")
        if v not in (None, "", "--", "N/A", "n/a", "[n/a]"):
            return str(v).strip()
    return ""


def _int(value: Any) -> int | None:
    s = str(value or "").replace(",", "").strip()
    return int(s) if s.isdigit() else None


def _float(value: Any) -> float | None:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


_SPEED_RE: Final = re.compile(r"(?i)(\d+(?:\.\d+)?)\s*([GMK])?")


def speed_mbps(value: Any) -> int | None:
    """'a-1000' / '1000' / '10G' / '1Gb/s' / '1000Mb/s' / '100M' -> Mb/s."""
    s = str(value or "").lower().replace("a-", "").replace("auto", "").strip()
    m = _SPEED_RE.search(s)
    if not m:
        return None
    n = float(m.group(1))
    unit = (m.group(2) or "").upper()
    mbps = n * 1000 if unit == "G" else n / 1000 if unit == "K" else n
    return int(mbps) if mbps >= 1 else None


def link_status(row: Row) -> str:
    """Normalise the many spellings to up / down / admin down / <other>."""
    admin = _first(row, "admin_state").lower()
    s = _first(row, "status", "link_status", "line_status", "link", "phy", "state").lower()
    if admin == "down" or "admin" in s or s in ("disabled", "*down", "adm", "adm-down"):
        return "admin down"
    if s in ("connected", "up", "u"):
        return "up"
    if s in ("notconnect", "notconnec", "down", "d", "sfpabsent", "xcvrabsen", "noconnect"):
        return "down"
    return s or "unknown"


_LLDP_CAP_CODES: Final = {
    "B": "Bridge", "R": "Router", "T": "Telephone", "W": "WLAN", "S": "Station",
    "P": "Repeater", "O": "Other", "C": "DOCSIS",
}  # fmt: skip


def lldp_caps(value: str) -> str:
    """'B,R' (Cisco letter codes) -> 'Bridge, Router'; words pass through."""
    v = value.strip()
    if re.fullmatch(r"[A-Z](\s*,\s*[A-Z])*", v):
        return ", ".join(_LLDP_CAP_CODES.get(c.strip(), c.strip()) for c in v.split(","))
    return v


def _out(results: list[CommandResult]) -> str:
    return "\n".join(r.output for r in results if r.output)


# --- mappers: ntc rows -> our capability shapes -------------------------------------

Mapper = Callable[[list[Row], CapArgs, Family], Any]


_FORTIOS_VERSION_RE: Final = re.compile(r"^(Forti\S+)\s+v(\S+?),build(\d+)")


def map_version(rows: list[Row], _a: CapArgs, _f: Family) -> dict[str, Any]:
    if not rows:
        return {}
    r = rows[0]
    out: dict[str, Any] = {}
    for key, src in (
        ("hostname", ("hostname",)),
        (
            "model",
            ("hardware", "model", "switch_model", "hardware_model", "board_name", "platform"),
        ),
        (
            "software_version",
            (
                "version",
                "junos_version",
                "sw_version",
                "os",
                "image",
                "product_version",
                "vrp_version",
            ),
        ),
        ("serial", ("serial", "serial_number")),
        ("uptime", ("uptime",)),
    ):
        v = _first(r, *src)
        if v:
            out[key] = v
    # FortiOS: "FortiGate-100F v7.2.8,build1639,240313 (GA.M)"
    m = _FORTIOS_VERSION_RE.match(out.get("software_version", ""))
    if m:
        out.setdefault("model", m.group(1))
        out["software_version"] = m.group(2)
        out["build"] = m.group(3)
    return out


def _ifname(r: Row) -> str:
    """The interface name. Cisco-style status tables also have NAME, but there it is
    the description; elsewhere (FortiOS, RouterOS) NAME is the interface."""
    return _first(r, "port", "interface") or ("" if "port" in r else _first(r, "name"))


def map_interfaces(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    out: list[Row] = []
    for r in rows:
        name = canon_if(_ifname(r), fam)
        if not name or (fam.strip_unit and "." in _ifname(r)):
            continue
        status = link_status(r)
        row: Row = {"name": name, "status": status, "up": status == "up"}
        row["enabled"] = status != "admin down"
        # Status tables put the description in NAME; detail tables in DESCRIPTION.
        desc = _first(r, "name") if "port" in r else ""
        desc = desc or _first(r, "description", "interface_description", "comment")
        if desc:
            row["description"] = desc
        for key, src in (
            ("vlan", ("vlan_id",)),
            ("duplex", ("duplex",)),
            ("type", ("type", "hardware_type", "port_type")),
        ):
            v = _first(r, *src)
            if v:
                row[key] = v
        spd = _first(r, "speed")
        if spd:
            row["speed"] = spd
            mbps = speed_mbps(spd)
            if mbps:
                row["speed_mbps"] = mbps
        out.append(row)
    return out


_STD: Final = {
    "in_packets": ("input_packets",),
    "out_packets": ("output_packets",),
    "in_errors": ("input_errors", "inerrors"),
    "out_errors": ("output_errors", "outerrors"),
    "in_crc": ("crc",),
    "in_runts": ("runts",),
    "in_giants": ("giants",),
    "in_discards": ("input_discards",),
    "out_discards": ("output_discards", "queue_output_drops"),
}


def _detail_row(r: Row, fam: Family) -> Row:
    row = map_interfaces([r], {}, fam)[0]
    mac = normalize_mac(_first(r, "mac_address", "hw_address"))
    if mac:
        row["mac"] = mac
    media = _first(r, "media_type")
    if media:
        row["media_type"] = media
    mtu = _int(_first(r, "mtu"))
    if mtu:
        row["mtu"] = mtu
        row["max_frame_size"] = mtu
    std = {k: n for k, src in _STD.items() if (n := _int(_first(r, *src))) is not None}
    if std:
        row["std_counters"] = std
    for key, src in (
        ("input_rate_bps", ("input_rate", "bandwidth_input_rate")),
        ("output_rate_bps", ("output_rate", "bandwidth_output_rate")),
    ):
        n = _int(re.sub(r"\D.*$", "", _first(r, *src)))
        if n is not None:
            row[key] = n
    flapped = _first(r, "last_link_flapped")
    if flapped:
        row["last_link_flapped"] = flapped
    return row


def map_interfaces_detail(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    return [_detail_row(r, fam) for r in rows if _ifname(r)]


def map_mikrotik_interfaces(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    """RouterOS flags: X = disabled, R = running (link up), S = slave (bridge port)."""
    out: list[Row] = []
    for r in rows:
        name = _first(r, "name")
        if not name:
            continue
        flags = _first(r, "status").upper()
        status = "admin down" if "X" in flags else "up" if "R" in flags else "down"
        row: Row = {"name": name, "status": status, "up": status == "up"}
        row["enabled"] = status != "admin down"
        for key, src in (
            ("type", "type"),
            ("description", "comment"),
            ("last_link_down", "last_link_down_time"),
            ("link_downs", "link_downs"),
        ):
            v = _first(r, src)
            if v:
                row[key] = v
        mac = normalize_mac(_first(r, "mac_address"))
        if mac:
            row["mac"] = mac
        out.append(row)
    return out


def map_edgerouter_interfaces(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    """EdgeOS 'S/L' columns: state u/A (admin up/down), link u/D."""
    out: list[Row] = []
    for r in rows:
        name = _first(r, "interface")
        if not name:
            continue
        state, link = _first(r, "state").lower(), _first(r, "link_status").lower()
        status = "admin down" if state == "a" else "up" if link == "u" else "down"
        row: Row = {"name": name, "status": status, "up": status == "up"}
        row["enabled"] = status != "admin down"
        desc = _first(r, "description")
        if desc:
            row["description"] = desc
        out.append(row)
    return out


def map_interface_detail(rows: list[Row], args: CapArgs, fam: Family) -> Row:
    want = canon_if(args.get("interface"), fam).lower()
    detail = map_interfaces_detail(rows, args, fam)
    return next((d for d in detail if d["name"].lower() == want), detail[0] if detail else {})


def map_lldp(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    out: list[Row] = []
    for r in rows:
        local = canon_if(_first(r, "local_interface"), fam)
        if not local:
            continue
        row: Row = {"local_port": local}
        # Cisco/Huawei: NEIGHBOR_PORT_ID = port ID, NEIGHBOR_INTERFACE = description.
        # Arista/Junos/Comware: NEIGHBOR_INTERFACE is the port ID.
        if "neighbor_port_id" in r:
            port_id, desc = _first(r, "neighbor_port_id"), _first(r, "neighbor_interface")
        else:
            port_id = _first(r, "neighbor_interface")
            desc = _first(r, "neighbor_interface_description")
        for key, value in (
            ("system_name", _first(r, "neighbor_name")),
            ("port_id", port_id),
            ("port_description", desc),
            ("chassis_id", _first(r, "chassis_id")),
            ("management_address", _first(r, "mgmt_address")),
            ("system_description", _first(r, "neighbor_description")),
            ("system_capabilities", lldp_caps(_first(r, "capabilities"))),
        ):
            if value:
                row[key] = value
        mac = normalize_mac(row.get("chassis_id", ""))
        if mac:
            row["chassis_id"] = mac
        row.setdefault("system_name", row.get("chassis_id", ""))
        out.append(row)
    return out


def map_mikrotik_neighbors(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    """'/ip neighbor print detail' (MNDP, LLDP and CDP neighbours) -> LLDP shape."""
    out: list[Row] = []
    for r in rows:
        # v7 lists the port and its bridge ("ether2,bridge"); the port comes first.
        local = _first(r, "interface").split(",")[0].strip()
        if not local:
            continue
        row: Row = {"local_port": local}
        for key, value in (
            ("system_name", _first(r, "identity")),
            ("port_id", _first(r, "interface_name")),
            ("management_address", _first(r, "ipv4_address", "ip_address")),
            ("system_description", _first(r, "system_description", "board", "platform")),
            ("system_capabilities", _first(r, "system_caps_enabled", "system_caps")),
        ):
            if value:
                row[key] = value
        mac = normalize_mac(_first(r, "mac_address"))
        if mac:
            row["chassis_id"] = mac
        row.setdefault("system_name", row.get("chassis_id", ""))
        out.append(row)
    return out


_NOT_A_PORT: Final = ("cpu", "switch", "router", "drop", "self")


def map_mac(rows: list[Row], args: CapArgs, fam: Family) -> list[Row]:
    want_mac = normalize_mac(str(args.get("mac") or ""))
    want_if = canon_if(args.get("interface"), fam).lower() if args.get("interface") else None
    want_vlan = args.get("vlan")
    out: list[Row] = []
    for r in rows:
        mac = normalize_mac(_first(r, "destination_address", "mac_address"))
        port = canon_if(
            _first(
                r, "destination_port", "ports", "on_interface", "interface", "logical_interface"
            ),
            fam,
        )
        if not mac or not port or port.lower().startswith((*_NOT_A_PORT, "sup-")):
            continue
        if _first(r, "local").lower() in ("true", "yes", "l"):
            continue  # RouterOS bridge's own MACs
        vraw = _first(r, "vlan_id", "vlan")
        vlan: int | str = int(vraw) if vraw.isdigit() else vraw
        if want_mac and mac != want_mac:
            continue
        if want_if and port.lower() != want_if:
            continue
        if want_vlan is not None and str(vlan) != str(want_vlan):
            continue
        kind = _first(r, "type", "state", "mac_flag").lower() or "dynamic"
        kind = {"d": "dynamic", "s": "static", "dl": "dynamic", "sl": "static"}.get(kind, kind)
        out.append({"vlan": vlan, "mac": mac, "port": port, "type": kind})
    return out


def map_arp(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    out: list[Row] = []
    for r in rows:
        ip = _first(r, "ip_address", "address")
        mac = normalize_mac(_first(r, "mac_address", "hardware_address"))
        if not ip or not mac:
            continue  # incomplete entries
        row: Row = {"ip": ip, "mac": mac, "interface": canon_if(_first(r, "interface"), fam)}
        kind = _first(r, "type", "flags")
        if kind:
            row["type"] = kind
        age = _first(r, "age", "age_min", "aging")
        if age:
            row["age"] = age
        out.append(row)
    return out


def map_vlans(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    vlans: dict[int, Row] = {}
    for r in rows:
        vid = _int(_first(r, "vlan_id", "tag"))
        if vid is None:
            continue
        row = vlans.setdefault(vid, {"vlan_id": vid, "ports": []})
        name = _first(r, "vlan_name", "description", "vlan_description", "name")
        if name and "name" not in row:
            row["name"] = name
        state = _first(r, "status", "vlan_status")
        if state and "state" not in row:
            row["state"] = state
        ports = r.get("interfaces") or r.get("interface") or []
        for p in ports if isinstance(ports, list) else [ports]:
            port = canon_if(p, fam)
            if port and port not in row["ports"]:
                row["ports"].append(port)
    return [vlans[k] for k in sorted(vlans)]


_CONNECTED_CODES: Final = {"c", "l", "direct", "connected", "local"}
_IP_RE: Final = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def map_routes(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    routes: dict[tuple[str, str], Row] = {}
    for r in rows:
        net = _first(r, "network", "destination", "destination_address", "ip_address")
        if not net:
            continue
        plen = _first(r, "prefix_length", "destination_address_subnet")
        prefix = net if "/" in net or not plen else f"{net}/{plen}"
        vrf = _first(r, "vrf", "routing_table")
        code = _first(r, "protocol", "type", "code", "flags")
        row = routes.setdefault((vrf, prefix), {"code": code, "prefix": prefix, "next_hops": []})
        if vrf:
            row["vrf"] = vrf
        via = _first(r, "nexthop_ip", "next_hop", "gateway")
        iface = canon_if(_first(r, "nexthop_if", "interface", "immediate_gw"), fam)
        if via and not _IP_RE.match(via.split("%")[0]):
            via, iface = "", iface or via  # RouterOS: the gateway is an interface
        flags = set(_first(r, "flags"))
        # PAN-OS flags "A C" / "A H" list the firewall's own address as next hop.
        own = any(t in ("C", "H") for t in code.split()) and len(code.split()) > 1
        if own or (
            not via
            and (
                code.lower() in _CONNECTED_CODES
                or _first(r, "direct")
                or "c" in flags
                or "C" in flags
            )
        ):
            row["connected"] = iface or True
            continue
        hop: Row = {}
        if via:
            hop["via"] = via
        if iface:
            hop["interface"] = iface
        for key in ("distance", "metric"):
            n = _int(_first(r, key))
            if n is not None:
                hop[key] = n
        if hop:
            row["next_hops"].append(hop)
    return list(routes.values())


def _lag(name: str, protocol: str, members: list[Row]) -> Row:
    bundled = sum(1 for m in members if m["bundled"])
    return {
        "name": name,
        "protocol": protocol.lower(),
        "members": members,
        "bundled_count": bundled,
        "up": bundled > 0,
    }


def map_port_channels(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    """Cisco / NX-OS / EOS summary tables: member flag 'P' = bundled."""
    out: list[Row] = []
    for r in rows:
        name = canon_if(_first(r, "bundle_name"), fam)
        if not name:
            continue
        ports = r.get("member_interface") or []
        flags = r.get("member_interface_status") or []
        members = [
            {"port": canon_if(p, fam), "bundled": "P" in f, "status": f}
            for p, f in zip(ports, flags, strict=False)
        ]
        out.append(_lag(name, _first(r, "bundle_protocol") or "static", members))
    return out


def _as_list(v: Any) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else [str(v)] if v not in (None, "") else []


def _lacp_bundled(mux: str, selection: str = "", bundled: str = "") -> bool:
    m = mux.lower().replace("_", " ")
    return (
        "collecting distributing" in m
        or selection.lower() == "selected"
        or bundled.lower() in ("yes", "true")
    )


def map_lacp_members(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    """LACP tables with one row (Junos: lists) of members per bundle; bundled when
    the member is collecting/distributing (or reported selected / bundled)."""
    lags: dict[str, list[Row]] = {}
    for r in rows:
        name = _first(r, "bundle_name")
        if not name:
            continue
        ports = _as_list(r.get("member_interface"))
        mux = _as_list(r.get("mux_state"))
        sel = _as_list(r.get("selection_state"))
        bun = _as_list(r.get("bundled"))
        members = lags.setdefault(name, [])
        for i, p in enumerate(ports):
            m = mux[i] if i < len(mux) else ""
            s = sel[i] if i < len(sel) else ""
            b = bun[i] if i < len(bun) else ""
            port = canon_if(p, fam)
            if port and all(x["port"] != port for x in members):
                members.append(
                    {"port": port, "bundled": _lacp_bundled(m, s, b), "status": m or s or b}
                )
    return [_lag(name, "lacp", members) for name, members in lags.items()]


map_junos_lacp = map_lacp_members


def map_huawei_eth_trunk(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    lags: dict[str, Row] = {}
    for r in rows:
        name, status = canon_if(_first(r, "eth_trunk"), fam), _first(r, "status")
        if not name:
            continue
        g = lags.setdefault(name, {"mode": _first(r, "working_mode"), "members": []})
        if status:  # partner-table rows carry no status
            g["members"].append(
                {
                    "port": canon_if(_first(r, "interface"), fam),
                    "bundled": status.lower() in ("selected", "up"),
                    "status": status,
                }
            )
    out = []
    for name, g in lags.items():
        mode = str(g["mode"]).lower()
        row = _lag(name, "lacp" if "lacp" in mode else "static", g["members"])
        row["mode"] = g["mode"]
        out.append(row)
    return out


def map_ip_interfaces(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    out: list[Row] = []
    for r in rows:
        name = canon_if(_first(r, "interface", "name"), fam)
        if not name:
            continue
        row: Row = {"name": name}
        ip = _first(r, "ip_address", "ip")
        if re.match(r"^\d+\.\d+\.\d+\.\d+", ip) and ip != "0.0.0.0":
            plen = _first(r, "prefix_length", "subnet")
            mask = _first(r, "netmask")
            if not plen and _IP_RE.match(mask):
                plen = str(sum(bin(int(o)).count("1") for o in mask.split(".")))
            row["ip_address"] = f"{ip}/{plen}" if plen and "/" not in ip else ip
        status = _first(r, "status", "line_status", "link")
        if status:
            row["status"] = status.lower()
        proto = _first(r, "proto", "protocol", "protocol_status")
        if proto:
            row["protocol"] = proto.lower()
        vrf = _first(r, "vrf")
        if vrf:
            row["vrf"] = vrf
        out.append(row)
    return out


def map_transceivers(rows: list[Row], _a: CapArgs, fam: Family) -> list[Row]:
    out: list[Row] = []
    for r in rows:
        name = canon_if(_first(r, "port", "interface"), fam)
        row: Row = {"interface": name}
        for key, src in (
            ("temperature_c", "temp"),
            ("voltage_v", "voltage"),
            ("current_ma", "bias_current"),
            ("tx_power_dbm", "tx_power"),
            ("rx_power_dbm", "rx_power"),
        ):
            v = _float(_first(r, src))
            if v is not None:
                row[key] = v
        if name and len(row) > 1:
            out.append(row)
    return out


_OK_STATES: Final = ("ok", "normal", "powered-up", "on", "good")


def map_nxos_environment(rows: list[Row], _a: CapArgs, _f: Family) -> dict[str, Any]:
    alerts: list[str] = []
    fans: list[Row] = []
    psus: list[Row] = []
    temps: list[Row] = []
    for r in rows:
        if _first(r, "fan"):
            st = _first(r, "fan_status")
            fans.append({"fan": _first(r, "fan"), "state": st})
            if st.lower() not in _OK_STATES:
                alerts.append(f"fan {_first(r, 'fan')}: {st}")
        if _first(r, "power_supply"):
            st = _first(r, "power_supply_status")
            psus.append(
                {"ps": _first(r, "power_supply"), "model": _first(r, "power_supply_model"),
                 "state": st}
            )  # fmt: skip
            if st.lower() not in _OK_STATES:
                alerts.append(f"power supply {_first(r, 'power_supply')}: {st}")
        if _first(r, "temperature_sensor"):
            label = f"{_first(r, 'temperature_module')}/{_first(r, 'temperature_sensor')}"
            st = _first(r, "temperature_status")
            temps.append(
                {
                    "index": label,
                    "temperature": _first(r, "temperature_current"),
                    "upper_alarm": _first(r, "temperature_major_thresh"),
                    "warning_c": _first(r, "temperature_minor_thresh"),
                    "status": st,
                }
            )
            if st and st.lower() not in _OK_STATES:
                alerts.append(f"temperature {label}: {st}")
    out: dict[str, Any] = {"healthy": not alerts, "alerts": alerts}
    for key, items in (("fans", fans), ("power_supplies", psus), ("temperature", temps)):
        if items:
            out[key] = items
    return out if len(out) > 2 else {}


# --- platform table -----------------------------------------------------------------


@dataclass(frozen=True)
class Spec:
    """One capability on one platform: the CLI command(s) and the template."""

    capability: str
    template: str
    mapper: Mapper
    command: str = ""
    """Fixed command; or use ``command_for`` for one built from tool arguments."""
    command_for: Callable[[CapArgs], str] | None = None
    shape: str = "list"
    name_field: str = "name"
    keys: tuple[str, ...] = ()
    """Template fields the mapper needs (checked by tests on ntc-templates upgrades)."""

    def build(self, args: CapArgs) -> list[str]:
        return [self.command_for(args) if self.command_for else self.command]


def _cmd(fmt: str) -> Callable[[CapArgs], str]:
    return lambda a: fmt.format(**a)


_SHOW: Final = "show"
_DISPLAY: Final = "display"
_GET: Final = "get"
_ROUTEROS: Final = "/"
"""RouterOS commands are menu paths ('/ip arp print'); see read_only_routeros."""

FAMILIES: Final[dict[str, Family]] = {
    "cisco_ios": Family("cisco_ios", _SHOW, _CISCO),
    "cisco_nxos": Family("cisco_nxos", _SHOW, _NXOS),
    "arista_eos": Family("arista_eos", _SHOW, _EOS),
    "juniper_junos": Family("juniper_junos", _SHOW, {}, strip_unit=True),
    "hp_comware": Family("hp_comware", _DISPLAY, _COMWARE),
    "huawei_vrp": Family("huawei_vrp", _DISPLAY, _HUAWEI),
    "fortinet": Family("fortinet", _GET, {}),
    "mikrotik_routeros": Family("mikrotik_routeros", _ROUTEROS, {}),
    "paloalto_panos": Family("paloalto_panos", _SHOW, {}),
    "ubiquiti_edgeswitch": Family("ubiquiti_edgeswitch", _SHOW, {}),
    "ubiquiti_edgerouter": Family("ubiquiti_edgerouter", _SHOW, {}),
}

# Netmiko device types -> ntc-templates platform.
NETMIKO_TO_NTC: Final[dict[str, str]] = {
    "cisco_ios": "cisco_ios",
    "cisco_xe": "cisco_ios",
    "cisco_nxos": "cisco_nxos",
    "arista_eos": "arista_eos",
    "juniper": "juniper_junos",
    "juniper_junos": "juniper_junos",
    "hp_comware": "hp_comware",
    "huawei": "huawei_vrp",
    "huawei_vrp": "huawei_vrp",
    "huawei_vrpv8": "huawei_vrp",
    "fortinet": "fortinet",
    "mikrotik_routeros": "mikrotik_routeros",
    "paloalto_panos": "paloalto_panos",
    # Netmiko's ubiquiti_edge is the EdgeSwitch class; UniFi switches run the same
    # FASTPATH CLI (Netmiko's UniFi class extends it).
    "ubiquiti_edge": "ubiquiti_edgeswitch",
    "ubiquiti_edgeswitch": "ubiquiti_edgeswitch",
    "ubiquiti_unifiswitch": "ubiquiti_edgeswitch",
    "ubiquiti_edgerouter": "ubiquiti_edgerouter",
}


def read_verb(device_type: str) -> str:
    """The read-only command verb for a Netmiko device type."""
    ntc = ntc_platform(device_type)
    if ntc:
        return FAMILIES[ntc].verb
    if device_type.startswith(("huawei", "hp_comware", "h3c")):
        return _DISPLAY
    return _SHOW


def _std_specs(p: str, *, ifcmd: str = "interfaces") -> list[Spec]:
    """Specs shared by the Cisco-like CLIs (IOS / NX-OS / EOS)."""
    return [
        Spec(VERSION, f"{p}_show_version.textfsm", map_version, "show version", shape="single",
             keys=("uptime",)),
        Spec(LLDP_NEIGHBORS, f"{p}_show_lldp_neighbors_detail.textfsm", map_lldp,
             "show lldp neighbors detail", name_field="system_name",
             keys=("local_interface", "neighbor_name", "neighbor_interface")),
        Spec(ARP, f"{p}_show_ip_arp.textfsm", map_arp, "show ip arp", name_field="ip",
             keys=("ip_address", "mac_address", "interface")),
        Spec(VLANS, f"{p}_show_vlan.textfsm", map_vlans, "show vlan",
             keys=("vlan_id", "vlan_name", "interfaces")),
        Spec(ROUTES, f"{p}_show_ip_route.textfsm", map_routes, "show ip route",
             name_field="prefix", keys=("network", "prefix_length", "protocol")),
        Spec(IP_INTERFACES, f"{p}_show_ip_interface_brief.textfsm", map_ip_interfaces,
             "show ip interface brief", keys=("interface", "ip_address", "status")),
        Spec(INTERFACE_DETAIL, f"{p}_show_{'interface' if p == 'cisco_nxos' else 'interfaces'}.textfsm",
             map_interface_detail, command_for=_cmd(f"show {ifcmd} {{interface}}"),
             shape="single", keys=("interface", "link_status", "description")),
        Spec(INTERFACES_DETAIL, f"{p}_show_{'interface' if p == 'cisco_nxos' else 'interfaces'}.textfsm",
             map_interfaces_detail, f"show {ifcmd}",
             keys=("interface", "link_status", "description")),
    ]  # fmt: skip


SPECS: Final[dict[str, list[Spec]]] = {
    "cisco_ios": [
        *_std_specs("cisco_ios"),
        Spec(INTERFACES, "cisco_ios_show_interfaces_status.textfsm", map_interfaces,
             "show interfaces status", keys=("port", "name", "status", "vlan_id", "speed")),
        Spec(MAC_TABLE, "cisco_ios_show_mac-address-table.textfsm", map_mac,
             "show mac address-table", name_field="port",
             keys=("destination_address", "destination_port", "vlan_id")),
        Spec(PORT_CHANNELS, "cisco_ios_show_etherchannel_summary.textfsm", map_port_channels,
             "show etherchannel summary",
             keys=("bundle_name", "member_interface", "member_interface_status")),
    ],
    "cisco_nxos": [
        *_std_specs("cisco_nxos", ifcmd="interface"),
        Spec(INTERFACES, "cisco_nxos_show_interface_status.textfsm", map_interfaces,
             "show interface status", keys=("port", "name", "status", "vlan_id", "speed")),
        Spec(MAC_TABLE, "cisco_nxos_show_mac_address-table.textfsm", map_mac,
             "show mac address-table", name_field="port",
             keys=("mac_address", "ports", "vlan_id")),
        Spec(PORT_CHANNELS, "cisco_nxos_show_port-channel_summary.textfsm", map_port_channels,
             "show port-channel summary",
             keys=("bundle_name", "member_interface", "member_interface_status")),
        Spec(ENVIRONMENT, "cisco_nxos_show_environment.textfsm", map_nxos_environment,
             "show environment", shape="single",
             keys=("fan", "fan_status", "power_supply", "temperature_current",
                   "temperature_major_thresh")),
    ],
    "arista_eos": [
        *_std_specs("arista_eos"),
        Spec(INTERFACES, "arista_eos_show_interfaces_status.textfsm", map_interfaces,
             "show interfaces status", keys=("port", "name", "status", "vlan_id", "speed")),
        Spec(MAC_TABLE, "arista_eos_show_mac_address-table.textfsm", map_mac,
             "show mac address-table", name_field="port",
             keys=("mac_address", "destination_port", "vlan_id")),
        Spec(PORT_CHANNELS, "arista_eos_show_port-channel_summary.textfsm", map_port_channels,
             "show port-channel summary",
             keys=("bundle_name", "member_interface", "member_interface_status")),
        Spec(TRANSCEIVERS, "arista_eos_show_interfaces_transceiver.textfsm", map_transceivers,
             "show interfaces transceiver", name_field="interface",
             keys=("port", "temp", "tx_power", "rx_power")),
    ],
    "juniper_junos": [
        Spec(VERSION, "juniper_junos_show_version.textfsm", map_version, "show version",
             shape="single", keys=("hostname", "model", "junos_version")),
        Spec(INTERFACES, "juniper_junos_show_interfaces.textfsm", map_interfaces,
             "show interfaces", keys=("interface", "link_status", "admin_state")),
        Spec(LLDP_NEIGHBORS, "juniper_junos_show_lldp_neighbors.textfsm", map_lldp,
             "show lldp neighbors", name_field="system_name",
             keys=("local_interface", "chassis_id", "neighbor_interface", "neighbor_name")),
        Spec(MAC_TABLE, "juniper_junos_show_ethernet-switching_table.textfsm", map_mac,
             "show ethernet-switching table", name_field="port",
             keys=("mac_address", "logical_interface", "vlan_id")),
        Spec(ARP, "juniper_junos_show_arp_no-resolve.textfsm", map_arp, "show arp no-resolve",
             name_field="ip", keys=("ip_address", "mac_address", "interface")),
        Spec(VLANS, "juniper_junos_show_vlans.textfsm", map_vlans, "show vlans",
             keys=("vlan_name", "tag", "interfaces")),
        Spec(PORT_CHANNELS, "juniper_junos_show_lacp_interfaces.textfsm", map_junos_lacp,
             "show lacp interfaces", keys=("bundle_name", "member_interface", "mux_state")),
    ],
    "hp_comware": [
        Spec(INTERFACES, "hp_comware_display_interface_brief.textfsm", map_interfaces,
             "display interface brief", keys=("interface", "link", "description")),
        Spec(INTERFACE_DETAIL, "hp_comware_display_interface.textfsm", map_interface_detail,
             command_for=_cmd("display interface {interface}"), shape="single",
             keys=("interface", "line_status", "description")),
        Spec(INTERFACES_DETAIL, "hp_comware_display_interface.textfsm", map_interfaces_detail,
             "display interface", keys=("interface", "line_status", "description")),
        Spec(LLDP_NEIGHBORS, "hp_comware_display_lldp_neighbor-information_verbose.textfsm",
             map_lldp, "display lldp neighbor-information verbose", name_field="system_name",
             keys=("local_interface", "neighbor_interface", "neighbor_name", "mgmt_address")),
        Spec(MAC_TABLE, "hp_comware_display_mac-address.textfsm", map_mac, "display mac-address",
             name_field="port", keys=("mac_address", "interface", "vlan_id")),
        Spec(ARP, "hp_comware_display_arp.textfsm", map_arp, "display arp", name_field="ip",
             keys=("ip_address", "mac_address", "interface")),
        Spec(VLANS, "hp_comware_display_vlan_all.textfsm", map_vlans, "display vlan all",
             keys=("vlan_id", "vlan_name")),
        Spec(ROUTES, "hp_comware_display_ip_routing-table.textfsm", map_routes,
             "display ip routing-table", name_field="prefix",
             keys=("network", "prefix_length", "protocol", "nexthop_ip")),
        Spec(IP_INTERFACES, "hp_comware_display_ip_interface.textfsm", map_ip_interfaces,
             "display ip interface brief", keys=("interface", "ip_address", "line_status")),
    ],
    "huawei_vrp": [
        Spec(VERSION, "huawei_vrp_display_version.textfsm", map_version, "display version",
             shape="single", keys=("model", "uptime", "vrp_version")),
        Spec(INTERFACES, "huawei_vrp_display_interface_brief.textfsm", map_interfaces,
             "display interface brief", keys=("interface", "phy")),
        Spec(INTERFACES_DETAIL, "huawei_vrp_display_interface_brief.textfsm",
             map_interfaces_detail, "display interface brief",
             keys=("interface", "phy", "inerrors", "outerrors")),
        Spec(INTERFACE_DETAIL, "huawei_vrp_display_interface.textfsm", map_interface_detail,
             command_for=_cmd("display interface {interface}"), shape="single",
             keys=("interface", "link_status", "interface_description")),
        Spec(LLDP_NEIGHBORS, "huawei_vrp_display_lldp_neighbor.textfsm", map_lldp,
             "display lldp neighbor", name_field="system_name",
             keys=("local_interface", "neighbor_port_id", "neighbor_name", "mgmt_address")),
        Spec(MAC_TABLE, "huawei_vrp_display_mac-address.textfsm", map_mac,
             "display mac-address", name_field="port",
             keys=("destination_address", "destination_port", "vlan_id")),
        Spec(VLANS, "huawei_vrp_display_vlan_brief.textfsm", map_vlans, "display vlan",
             keys=("vlan_id", "interface")),
        Spec(PORT_CHANNELS, "huawei_vrp_display_eth-trunk.textfsm", map_huawei_eth_trunk,
             "display eth-trunk", keys=("eth_trunk", "interface", "status")),
    ],
    "fortinet": [
        Spec(VERSION, "fortinet_get_system_status.textfsm", map_version, "get system status",
             shape="single", keys=("hostname", "version", "serial_number")),
        Spec(INTERFACES, "fortinet_get_system_interface_physical.textfsm", map_interfaces,
             "get system interface physical", keys=("name", "status", "speed", "duplex")),
        Spec(IP_INTERFACES, "fortinet_get_system_interface_physical.textfsm",
             map_ip_interfaces, "get system interface physical",
             keys=("name", "ip_address", "netmask", "status")),
        Spec(ARP, "fortinet_get_system_arp.textfsm", map_arp, "get system arp",
             name_field="ip", keys=("ip_address", "mac_address", "interface")),
        Spec(ROUTES, "fortinet_get_router_info_routing-table_all.textfsm", map_routes,
             "get router info routing-table all", name_field="prefix",
             keys=("type", "destination", "gateway", "interface")),
    ],
    "mikrotik_routeros": [
        Spec(VERSION, "mikrotik_routeros_system_resource_print.textfsm", map_version,
             "/system resource print", shape="single",
             keys=("version", "board_name", "uptime")),
        Spec(INTERFACES, "mikrotik_routeros_interface_print_terse_without-paging.textfsm",
             map_mikrotik_interfaces, "/interface print terse without-paging",
             keys=("name", "status", "type", "mac_address")),
        Spec(LLDP_NEIGHBORS, "mikrotik_routeros_ip_neighbor_print_detail.textfsm",
             map_mikrotik_neighbors, "/ip neighbor print detail", name_field="system_name",
             keys=("interface", "identity", "mac_address", "interface_name")),
        Spec(MAC_TABLE, "mikrotik_routeros_interface_bridge_host_print_terse_without-paging.textfsm",
             map_mac, "/interface bridge host print terse without-paging", name_field="port",
             keys=("mac_address", "on_interface", "vlan_id", "local")),
        Spec(ARP, "mikrotik_routeros_ip_arp_print_terse_without-paging.textfsm", map_arp,
             "/ip arp print terse without-paging", name_field="ip",
             keys=("address", "mac_address", "interface")),
        Spec(ROUTES, "mikrotik_routeros_ip_route_print_terse_without-paging.textfsm",
             map_routes, "/ip route print terse without-paging", name_field="prefix",
             keys=("destination_address", "gateway", "distance", "flags")),
        Spec(IP_INTERFACES, "mikrotik_routeros_ip_address_print.textfsm", map_ip_interfaces,
             "/ip address print", keys=("ip", "interface")),
        Spec(VLANS, "mikrotik_routeros_interface_vlan_print_detail.textfsm", map_vlans,
             "/interface vlan print detail", keys=("vlan_id", "name")),
    ],
    "paloalto_panos": [
        Spec(VERSION, "paloalto_panos_show_system_info.textfsm", map_version,
             "show system info", shape="single",
             keys=("hostname", "model", "os", "serial", "uptime")),
        Spec(INTERFACES, "paloalto_panos_show_interface_hardware.textfsm", map_interfaces,
             "show interface hardware", keys=("interface", "state", "speed", "duplex")),
        Spec(IP_INTERFACES, "paloalto_panos_show_interface_logical.textfsm", map_ip_interfaces,
             "show interface logical", keys=("interface", "ip_address", "zone")),
        Spec(LLDP_NEIGHBORS, "paloalto_panos_show_lldp_neighbors_all.textfsm", map_lldp,
             "show lldp neighbors all", name_field="system_name",
             keys=("local_interface", "neighbor_interface", "neighbor_name", "mgmt_address")),
        Spec(MAC_TABLE, "paloalto_panos_show_mac_all.textfsm", map_mac, "show mac all",
             name_field="port", keys=("mac_address", "interface", "vlan_id")),
        Spec(ARP, "paloalto_panos_show_arp_all.textfsm", map_arp, "show arp all",
             name_field="ip", keys=("ip_address", "mac_address", "interface")),
        Spec(ROUTES, "paloalto_panos_show_routing_route.textfsm", map_routes,
             "show routing route", name_field="prefix",
             keys=("network", "nexthop_ip", "nexthop_if", "flags")),
        Spec(PORT_CHANNELS, "paloalto_panos_show_lacp_aggregate-ethernet_all.textfsm",
             map_lacp_members, "show lacp aggregate-ethernet all",
             keys=("bundle_name", "member_interface", "mux_state", "selection_state")),
    ],
    "ubiquiti_edgeswitch": [
        Spec(VERSION, "ubiquiti_edgeswitch_show_version.textfsm", map_version, "show version",
             shape="single", keys=("switch_model", "version", "serial")),
        Spec(VLANS, "ubiquiti_edgeswitch_show_vlan.textfsm", map_vlans, "show vlan",
             keys=("vlan_id", "vlan_name")),
        Spec(ARP, "ubiquiti_edgeswitch_show_arp.textfsm", map_arp, "show arp", name_field="ip",
             keys=("ip_address", "mac_address", "interface")),
    ],
    "ubiquiti_edgerouter": [
        Spec(VERSION, "ubiquiti_edgerouter_show_version.textfsm", map_version, "show version",
             shape="single", keys=("hardware_model", "version", "uptime")),
        Spec(INTERFACES, "ubiquiti_edgerouter_show_interfaces.textfsm",
             map_edgerouter_interfaces, "show interfaces",
             keys=("interface", "state", "link_status", "description")),
        Spec(IP_INTERFACES, "ubiquiti_edgerouter_show_interfaces.textfsm", map_ip_interfaces,
             "show interfaces", keys=("interface", "ip_address")),
        Spec(ARP, "ubiquiti_edgerouter_show_arp.textfsm", map_arp, "show arp", name_field="ip",
             keys=("ip_address", "mac_address", "interface")),
        Spec(ROUTES, "ubiquiti_edgerouter_show_ip_route.textfsm", map_routes, "show ip route",
             name_field="prefix", keys=("code", "ip_address", "prefix_length", "nexthop_ip")),
    ],
}  # fmt: skip


def ntc_platform(device_type: str) -> str | None:
    return NETMIKO_TO_NTC.get(device_type)


def _structured(spec: Spec, fam: Family) -> Capability:
    def parse(results: list[CommandResult], args: CapArgs) -> Any:
        text = _out(results)
        if not text.strip():
            return {} if spec.shape == "single" else []
        return spec.mapper(parse_with(spec.template, text), args, fam)

    return Capability(
        spec.capability,
        "single" if spec.shape == "single" else "list",
        spec.build,
        parse,
        name_field=spec.name_field,
        description=f"ntc-templates: {spec.template}",
    )


# --- text capabilities ------------------------------------------------------------


def _tail(n_default: int = 50) -> Callable[[list[CommandResult], CapArgs], str]:
    def parse(results: list[CommandResult], args: CapArgs) -> str:
        lines = [ln for ln in _out(results).splitlines() if ln.strip()]
        return "\n".join(lines[-int(args.get("lines") or n_default) :])

    return parse


def _redacted(results: list[CommandResult], _args: CapArgs) -> str:
    return redact_config(_out(results))


_TEXT: Final[dict[str, dict[str, Callable[[CapArgs], list[str]]]]] = {
    _SHOW: {
        RUNNING_CONFIG: lambda a: [
            f"show running-config interface {a['interface']}"
            if a.get("interface")
            else "show running-config"
        ],
        LOGS: lambda _a: ["show logging"],
    },
    _DISPLAY: {
        RUNNING_CONFIG: lambda a: [
            f"display current-configuration interface {a['interface']}"
            if a.get("interface")
            else "display current-configuration"
        ],
        LOGS: lambda _a: ["display logbuffer"],
    },
}

# Per-platform overrides and additions (NTP / spanning tree need the exact syntax).
# None removes a generic text capability the platform can't answer safely.
_TEXT_PLATFORM: Final[dict[str, dict[str, Callable[[CapArgs], list[str]] | None]]] = {
    # FortiOS: "show" prints configuration including certificate private keys
    # (multi-line PEM no line redaction can hold) and logs need 'execute'; neither
    # is offered. MikroTik /export hides secrets by default on v7; v6 values are
    # caught by the key=value redaction. PAN-OS config is XML with hashed and
    # encrypted secrets: use the PAN-OS MCP for config and logs.
    "mikrotik_routeros": {
        RUNNING_CONFIG: lambda _a: ["/export"],
        LOGS: lambda _a: ["/log print without-paging"],
    },
    "paloalto_panos": {RUNNING_CONFIG: None, LOGS: None},
    "ubiquiti_edgeswitch": {LOGS: lambda _a: ["show logging buffered"]},
    "ubiquiti_edgerouter": {
        RUNNING_CONFIG: lambda _a: ["show configuration"],
        LOGS: lambda a: [f"show log tail {int(a.get('lines') or 50)}"],
    },
    "cisco_ios": {
        NTP: lambda _a: ["show ntp status"],
        SPANNING_TREE: lambda _a: ["show spanning-tree"],
    },
    "cisco_nxos": {
        NTP: lambda _a: ["show ntp peer-status"],
        SPANNING_TREE: lambda _a: ["show spanning-tree"],
        LOGS: lambda a: [f"show logging last {int(a.get('lines') or 50)}"],
    },
    "arista_eos": {
        NTP: lambda _a: ["show ntp status"],
        SPANNING_TREE: lambda _a: ["show spanning-tree"],
    },
    "juniper_junos": {
        RUNNING_CONFIG: lambda a: [
            f"show configuration interfaces {a['interface']}"
            if a.get("interface")
            else "show configuration"
        ],
        LOGS: lambda a: [f"show log messages | last {int(a.get('lines') or 50)}"],
        NTP: lambda _a: ["show ntp associations no-resolve"],
        SPANNING_TREE: lambda _a: ["show spanning-tree bridge"],
    },
    "hp_comware": {
        NTP: lambda _a: ["display ntp-service status"],
        SPANNING_TREE: lambda _a: ["display stp brief"],
    },
    "huawei_vrp": {
        NTP: lambda _a: ["display ntp status"],
        SPANNING_TREE: lambda _a: ["display stp brief"],
    },
}


def text_capabilities(verb: str, ntc: str | None) -> dict[str, Capability]:
    builders: dict[str, Callable[[CapArgs], list[str]] | None] = dict(_TEXT.get(verb, {}))
    if ntc:
        builders.update(_TEXT_PLATFORM.get(ntc, {}))
    out: dict[str, Capability] = {}
    for name, build in builders.items():
        if build is None:
            continue
        parse = _redacted if name == RUNNING_CONFIG else _tail(50) if name == LOGS else None
        out[name] = Capability(name, "text", build, parse)
    return out


# --- RouterOS read-only command rule ---------------------------------------------

_ROUTEROS_WRITE_WORDS: Final = frozenset(
    {
        "set",
        "add",
        "remove",
        "enable",
        "disable",
        "reset",
        "reset-counters",
        "move",
        "unset",
        "comment",
        "edit",
        "export",
        "import",
        "run",
        "execute",
        "reboot",
        "shutdown",
        "upgrade",
        "print-to-file",
        "monitor-traffic",
    }
)
# Menus whose 'print' shows secrets (PPP secrets, Wi-Fi keys, WireGuard private
# keys, SNMP communities, IPsec PSKs, RADIUS secrets, certificates).
_ROUTEROS_BLOCKED_MENUS: Final = (
    "secret", "security-profile", "wireguard", "snmp", "ipsec", "radius", "certificate",
    "user-manager", "hotspot", "password", "wifi", "wireless", "file",
)  # fmt: skip
_ROUTEROS_RE: Final = re.compile(
    r"^(/[a-z0-9][a-z0-9/ \-]*?) print(?: (?:detail|terse|brief|without-paging))*$"
)
# Menus that may be printed: exact paths only. Anything else (tunnels and PPP
# clients with passwords, e-mail, scripts, routing auth keys, ...) is refused,
# so a menu added in a future RouterOS release is refused until listed here.
_ROUTEROS_MENUS: Final = frozenset(
    {
        "/interface", "/interface ethernet", "/interface vlan", "/interface bonding",
        "/interface bridge", "/interface bridge port", "/interface bridge host",
        "/interface bridge vlan", "/interface list", "/interface list member",
        "/ip address", "/ip arp", "/ip route", "/ip neighbor", "/ip pool",
        "/ip dhcp-server lease", "/ip dhcp-client",
        "/ipv6 address", "/ipv6 route", "/ipv6 neighbor", "/routing route",
        "/system resource", "/system identity", "/system routerboard", "/system health",
        "/system clock", "/system package", "/system license", "/log",
    }
)  # fmt: skip


def validate_routeros(command: str) -> tuple[str | None, str | None]:
    """RouterOS: only '/<menu path> print [detail|terse|brief|without-paging]'."""
    cmd = " ".join(command.split()).lower()
    m = _ROUTEROS_RE.match(cmd)
    if not m:
        return None, (
            "Only read-only RouterOS commands of the form '/<menu> print "
            "[detail|terse|brief|without-paging]' are allowed (no 'where' filters)."
        )
    words = cmd.replace("/", " ").split()
    if any(w in _ROUTEROS_WRITE_WORDS for w in words):
        return None, "Only 'print' is allowed on RouterOS."
    if any(b in w for w in words for b in _ROUTEROS_BLOCKED_MENUS):
        return None, "That RouterOS menu prints secrets and is blocked by this server."
    if m.group(1) not in _ROUTEROS_MENUS:
        return None, (
            "That RouterOS menu is not on this server's read list. Allowed: "
            + ", ".join(sorted(_ROUTEROS_MENUS))
        )
    return cmd, None


def structured_capabilities(device_type: str) -> dict[str, Capability]:
    """Template-backed capabilities for a Netmiko device type (empty if uncovered)."""
    ntc = ntc_platform(device_type)
    if ntc is None:
        return {}
    fam = FAMILIES[ntc]
    return {s.capability: _structured(s, fam) for s in SPECS[ntc] if template_exists(s.template)}


__all__ = [
    "FAMILIES",
    "NETMIKO_TO_NTC",
    "SPECS",
    "Family",
    "Spec",
    "canon_if",
    "link_status",
    "lldp_caps",
    "ntc_platform",
    "parse_with",
    "read_verb",
    "speed_mbps",
    "structured_capabilities",
    "template_exists",
    "template_values",
    "text_capabilities",
    "validate_routeros",
]
