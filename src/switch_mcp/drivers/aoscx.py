"""HPE Aruba Networking AOS-CX driver (CX 6000 / 6100 / 6200 / 6300 / 8xxx).

Structured capabilities use the AOS-CX REST API (JSON, schema v10.08 with a
v10.04 fallback; both exist on every CX switch in the fleet). CLI reads
(``run_show_command``, NTP status, running-config, spanning tree) go over SSH
inside the same transport.

Written against live CX 6200F (ML.10.13, 2-member stack) and CX 6000
(PL.10.08 / PL.10.16) responses. Facts the parsers rely on:

* Collections fetched with ``depth=2`` are dicts keyed by the resource key;
  wildcard paths (``/system/vlans/*/macs``) nest one more level (parent key,
  URL-encoded for interfaces: ``1%2F1%2F13``).
* Interface ``statistics`` **omit zero-valued counters** (no zero value appears
  in any port's statistics), and ports that were never up have an empty dict.
  So for a port *with* statistics a missing error counter is 0; a port with
  none is reported without counters (unknown), never as clean.
* Temperatures are milli-degrees C. Neither REST nor CLI exposes alarm
  thresholds; each sensor has a ``status`` (``normal`` or otherwise).
* Transceivers report alarm/warning *flags* but no DOM readings over REST.

Ports: ``1/1/1`` (member/slot/port), LAGs ``lag<N>``, SVIs ``vlan<N>``.
"""

from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Any, Final
from urllib.parse import quote, unquote

from ..analysis import normalize_mac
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

_IFACE: Final = r"(?:\d{1,2}/\d{1,2}/\d{1,3}(?::\d)?|lag\d{1,4}|vlan\d{1,4}|mgmt|loopback\d{1,3})"
_PORT_RE: Final = re.compile(r"^\d+/\d+/\d+(?::\d)?$")

_IF_BASE: Final = (
    "name,type,description,admin_state,link_state,link_speed,duplex,mtu,"
    "applied_vlan_mode,applied_vlan_tag,applied_vlan_trunks,hw_intf_info,"
    "interfaces,bond_status,lacp_status,ip4_address,link_resets"
)
_IF_ALL: Final = f"GET /system/interfaces?depth=2&attributes={_IF_BASE}"
_IF_STATS: Final = (
    f"GET /system/interfaces?depth=2&attributes={_IF_BASE},statistics,rate_statistics"
)


# --- helpers -------------------------------------------------------------------


def _data(results: list[CommandResult], path_prefix: str) -> Any:
    """Parsed JSON of the first result whose REST path starts with ``path_prefix``."""
    for r in results:
        if r.command.startswith(f"GET {path_prefix}") and r.data is not None:
            return r.data
    return None


def _text(results: list[CommandResult]) -> str:
    return "\n".join(r.output for r in results if r.output)


def _leaves(data: Any, marker: str) -> list[tuple[str | None, dict[str, Any]]]:
    """Wildcard-collection entries as ``(parent_key, entry)``.

    Firmware differs in how ``/a/*/b?depth=2`` nests: 10.13 groups by the parent
    (``{"default": {"0.0.0.0/0": {...}}}``) while 10.08 repeats the entry key
    (``{"0.0.0.0/0": {"0.0.0.0/0": {...}}}``) or returns entries directly. An
    entry is any dict holding ``marker``; ``parent_key`` is None when there is
    no real parent level.
    """
    out: list[tuple[str | None, dict[str, Any]]] = []
    if not isinstance(data, dict):
        return out
    for outer, value in data.items():
        if not isinstance(value, dict):
            continue
        if marker in value:
            out.append((None, value))
            continue
        for inner, leaf in value.items():
            if isinstance(leaf, dict) and marker in leaf:
                out.append((None if inner == outer else str(outer), leaf))
    return out


def _ref_names(ref: Any) -> list[str]:
    """``{"1/1/49": "/rest/.../1%2F1%2F49"}`` -> ``["1/1/49"]``."""
    return [unquote(str(k)) for k in ref] if isinstance(ref, dict) else []


def _port_sort(name: str) -> tuple[Any, ...]:
    nums = [int(x) for x in re.findall(r"\d+", name)]
    kind = 0 if _PORT_RE.match(name) else 1 if name.startswith("lag") else 2
    return (kind, *nums)


def _mbps(value: Any) -> int | None:
    try:
        return int(int(value) / 1_000_000) if value else None
    except (TypeError, ValueError):
        return None


def _media_type(hw: Any) -> str | None:
    """hw_intf_info.max_speed (Mb/s) -> media string the speed check understands."""
    try:
        mbps = int((hw or {}).get("max_speed") or 0)
    except (TypeError, ValueError):
        return None
    for limit, label in ((100_000, "100G"), (40_000, "40G"), (25_000, "25G"), (10_000, "10G")):
        if mbps >= limit:
            return label
    return {5000: "5G", 2500: "2.5G", 1000: "1000BASE", 100: "100BASE"}.get(mbps)


def _uptime(boot_time: Any) -> str | None:
    try:
        seconds = int(time.time() - float(boot_time))
    except (TypeError, ValueError):
        return None
    days, rem = divmod(max(seconds, 0), 86400)
    return f"{days} days, {rem // 3600} hours, {rem % 3600 // 60} minutes"


# --- version -----------------------------------------------------------------------


def parse_version(results: list[CommandResult], _args: CapArgs | None = None) -> dict[str, Any]:
    system = _data(results, "/system?") or {}
    out: dict[str, Any] = {}
    if isinstance(system, dict):
        for src, dst in (
            ("hostname", "hostname"),
            ("platform_name", "platform"),
            ("software_version", "software_version"),
        ):
            if system.get(src):
                out[dst] = system[src]
        up = _uptime(system.get("boot_time"))
        if up:
            out["uptime"] = up
    subsystems = _data(results, "/system/subsystems") or {}
    members = 0
    if isinstance(subsystems, dict):
        for key, sub in sorted(subsystems.items()):
            if not str(key).startswith("chassis") or not isinstance(sub, dict):
                continue
            info = sub.get("product_info") or {}
            if not isinstance(info, dict) or not info.get("serial_number"):
                continue
            members += 1
            if members == 1:
                for src, dst in (
                    ("product_name", "model"),
                    ("part_number", "product_number"),
                    ("serial_number", "serial"),
                ):
                    if info.get(src):
                        out[dst] = info[src]
    if members > 1:
        out["stack_members"] = members
    return out


# --- interfaces ----------------------------------------------------------------------

# AOS-CX statistic -> standard counter name used by the OS-agnostic diagnostics.
_STD_COUNTERS: Final = {
    "rx_crc_err": "in_crc",
    "rx_errors": "in_errors",
    "tx_errors": "out_errors",
    "rx_runts": "in_runts",
    "rx_giants": "in_giants",
    "tx_dropped": "out_discards",
    "fe_if_in_discard_packets": "in_discards",
}


def _lag_members(ifs: dict[str, Any]) -> dict[str, str]:
    """member port -> lag name."""
    out: dict[str, str] = {}
    for name, v in ifs.items():
        if isinstance(v, dict) and v.get("type") == "lag":
            for m in _ref_names(v.get("interfaces")):
                out[m] = unquote(name)
    return out


def _iface_row(name: str, v: dict[str, Any], lag_of: dict[str, str]) -> dict[str, Any]:
    hw = v.get("hw_intf_info") or {}
    link = str(v.get("link_state") or "").lower()
    if v.get("type") == "lag":
        link = str((v.get("bond_status") or {}).get("state") or link).lower()
    row: dict[str, Any] = {
        "name": name,
        "status": link or "unknown",
        "up": link == "up",
        "enabled": v.get("admin_state") != "down",
        "type": hw.get("description") or hw.get("connector") or v.get("type"),
    }
    if v.get("description"):
        row["description"] = v["description"]
    speed = _mbps(v.get("link_speed"))
    if v.get("type") == "lag":
        speed = _mbps((v.get("bond_status") or {}).get("bond_speed"))
    if speed and row["up"]:
        row["speed_mbps"] = speed
    if v.get("duplex") and row["up"]:
        row["duplex"] = v["duplex"]
    if v.get("applied_vlan_mode"):
        row["mode"] = v["applied_vlan_mode"]
    if name in lag_of:
        row["trunk"] = lag_of[name]
    media = _media_type(hw)
    if media:
        row["media_type"] = media
    return row


def _ifaces(results: list[CommandResult]) -> dict[str, Any]:
    data = _data(results, "/system/interfaces?") or {}
    return {unquote(k): v for k, v in data.items() if isinstance(v, dict)}


def parse_interfaces(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    ifs = _ifaces(results)
    lag_of = _lag_members(ifs)
    rows = [
        _iface_row(n, v, lag_of)
        for n, v in ifs.items()
        if v.get("type") in ("system", "lag") and (_PORT_RE.match(n) or n.startswith("lag"))
    ]
    return sorted(rows, key=lambda r: _port_sort(r["name"]))


def _detail(name: str, v: dict[str, Any], lag_of: dict[str, str]) -> dict[str, Any]:
    row = _iface_row(name, v, lag_of)
    row["state"] = row["status"]
    stats = v.get("statistics") or {}
    if stats:
        # Zero-valued counters are omitted by AOS-CX: absent error counter == 0.
        std = {s: int(stats.get(raw, 0)) for raw, s in _STD_COUNTERS.items()}
        std["in_packets"] = int(stats.get("rx_packets", 0))
        std["out_packets"] = int(stats.get("tx_packets", 0))
        row["std_counters"] = std
        row["counters"] = {k: val for k, val in stats.items() if isinstance(val, int)}
    rates = v.get("rate_statistics") or {}
    for src, dst in (
        ("rx_bytes_per_second", "input_rate_bps"),
        ("tx_bytes_per_second", "output_rate_bps"),
    ):
        if isinstance(rates.get(src), (int, float)):
            row[dst] = int(rates[src] * 8)
    if v.get("mtu"):
        row["max_frame_size"] = v["mtu"]
    if v.get("link_resets") is not None:
        row["link_resets"] = v["link_resets"]
    return row


def parse_all_interface_detail(
    results: list[CommandResult], _args: CapArgs
) -> list[dict[str, Any]]:
    ifs = _ifaces(results)
    lag_of = _lag_members(ifs)
    rows = [
        _detail(n, v, lag_of)
        for n, v in ifs.items()
        if v.get("type") == "system" and _PORT_RE.match(n)
    ]
    return sorted(rows, key=lambda r: _port_sort(r["name"]))


def build_interface_detail(args: CapArgs) -> list[str]:
    name = quote(str(args["interface"]), safe="")
    return [
        f"GET /system/interfaces/{name}?attributes={_IF_BASE},statistics,rate_statistics",
        _IF_ALL.replace(_IF_BASE, "name,type,interfaces"),  # LAG membership
    ]


def parse_interface_detail(results: list[CommandResult], args: CapArgs) -> dict[str, Any]:
    one_if = next(
        (
            r.data
            for r in results
            if r.command.startswith("GET /system/interfaces/") and isinstance(r.data, dict)
        ),
        None,
    )
    if not one_if:
        return {}
    lag_of = _lag_members(_ifaces(results))
    return _detail(str(args.get("interface")), one_if, lag_of)


# --- vlans -------------------------------------------------------------------------------


def parse_vlans(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    vlans_raw = _data(results, "/system/vlans?") or {}
    vlans: dict[int, dict[str, Any]] = {}
    for key, v in vlans_raw.items():
        if not isinstance(v, dict):
            continue
        vid = int(v.get("id") or key)
        vlans[vid] = {
            "vlan_id": vid,
            "name": v.get("name") or "",
            "state": v.get("oper_state") or v.get("admin"),
            "untagged": [],
            "tagged": [],
        }
    for name, v in _ifaces(results).items():
        mode = v.get("applied_vlan_mode")
        if not mode or not (_PORT_RE.match(name) or name.startswith("lag")):
            continue
        native = [int(x) for x in _ref_names(v.get("applied_vlan_tag")) if x.isdigit()]
        trunks = [int(x) for x in _ref_names(v.get("applied_vlan_trunks")) if x.isdigit()]
        if mode in ("native-untagged", "native-tagged") and not trunks:
            trunks = list(vlans)  # 'vlan trunk allowed all'
        untagged = native if mode in ("access", "native-untagged") else []
        tagged = [t for t in trunks if t not in untagged] if mode != "access" else []
        for vid in untagged:
            vlans.setdefault(vid, {"vlan_id": vid, "name": "", "untagged": [], "tagged": []})[
                "untagged"
            ].append(name)
        for vid in tagged:
            vlans.setdefault(vid, {"vlan_id": vid, "name": "", "untagged": [], "tagged": []})[
                "tagged"
            ].append(name)
    for row in vlans.values():
        row["untagged"].sort(key=_port_sort)
        row["tagged"].sort(key=_port_sort)
    return [vlans[k] for k in sorted(vlans)]


# --- mac / arp / lldp ------------------------------------------------------------------------


def parse_mac_table(results: list[CommandResult], args: CapArgs) -> list[dict[str, Any]]:
    data = _data(results, "/system/vlans/*/macs") or {}
    want_mac = normalize_mac(str(args.get("mac") or ""))
    want_if = str(args.get("interface") or "").lower()
    want_vlan = args.get("vlan")
    rows: list[dict[str, Any]] = []
    for vlan_key, macs in data.items():
        if not isinstance(macs, dict):
            continue
        for key, m in macs.items():
            if not isinstance(m, dict):
                continue
            mac = normalize_mac(str(m.get("mac_addr") or key.split(",")[-1]))
            ports = _ref_names(m.get("port"))
            port = ports[0] if ports else ""
            vlan = int(vlan_key)
            if want_mac and mac != want_mac:
                continue
            if want_if and port.lower() != want_if:
                continue
            if want_vlan is not None and vlan != int(want_vlan):
                continue
            rows.append(
                {"vlan": vlan, "mac": mac, "port": port, "type": m.get("from") or "dynamic"}
            )
    return sorted(rows, key=lambda r: (r["vlan"], r["mac"] or ""))


def parse_arp(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    data = _data(results, "/system/vrfs/*/neighbors") or {}
    rows: list[dict[str, Any]] = []
    for vrf, e in _leaves(data, "ip_address"):
        if e.get("address_family", "ipv4") != "ipv4":
            continue
        phy = _ref_names(e.get("phy_port"))
        l3 = _ref_names(e.get("port"))
        row = {
            "ip": e.get("ip_address"),
            "mac": normalize_mac(str(e.get("mac") or "")),
            "interface": phy[0] if phy else (l3[0] if l3 else ""),
            "type": e.get("from"),
            "state": e.get("state"),
        }
        if l3:
            row["l3_interface"] = l3[0]
        if vrf not in (None, "default"):
            row["vrf"] = vrf
        rows.append(row)
    return rows


def parse_lldp(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    data = _data(results, "/system/interfaces/*/lldp_neighbors") or {}
    rows: list[dict[str, Any]] = []
    for port_key, neighbors in data.items():
        if not isinstance(neighbors, dict):
            continue
        for n in neighbors.values():
            if not isinstance(n, dict):
                continue
            info = n.get("neighbor_info") or {}
            chassis = str(n.get("chassis_id") or "")
            row: dict[str, Any] = {
                "local_port": unquote(port_key),
                "chassis_id": normalize_mac(chassis) or chassis,
                "port_id": n.get("port_id"),
                "system_name": info.get("chassis_name") or normalize_mac(chassis) or chassis,
            }
            for src, dst in (
                ("port_description", "port_description"),
                ("chassis_description", "system_description"),
                ("chassis_capability_enabled", "system_capabilities"),
            ):
                if info.get(src):
                    row[dst] = info[src]
            mgmt = [x.strip() for x in str(info.get("mgmt_ip_list") or "").split(",") if x.strip()]
            if mgmt:
                row["management_address"] = mgmt[0]
            rows.append(row)
    return sorted(rows, key=lambda r: _port_sort(r["local_port"]))


# --- transceivers ------------------------------------------------------------------------------


def parse_transceivers(results: list[CommandResult], args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, v in _ifaces(results).items():
        pm = v.get("pm_info") or {}
        part = pm.get("proprietary_product_number") or pm.get("vendor_part_number")
        if not part:
            continue  # copper / empty cage
        row: dict[str, Any] = {
            "interface": name,
            "type": pm.get("connector") or pm.get("xcvr_desc"),
            "vendor": pm.get("vendor_name"),
            "part_number": part,
            "serial": pm.get("proprietary_serial_number") or pm.get("vendor_serial_number"),
            "dom_supported": bool(pm.get("dom_supported")),
        }
        if pm.get("wavelength"):
            row["wavelength"] = pm["wavelength"]
        if pm.get("connector_status") and pm["connector_status"] != "supported":
            row["connector_status"] = pm["connector_status"]
        flags = {
            k
            for k, val in pm.items()
            if re.search(r"_(alarm|warning)$", k) and str(val).lower() == "on"
        }
        # A reading can't be too high AND too low at once: both alarms set means the
        # module returns no valid DOM data (seen on third-party copper pigtails that
        # report 0xFFFF), not a failing optic.
        bogus = {
            m.group(1)
            for k in flags
            if (m := re.match(r"(.+)_high_alarm$", k)) and f"{m.group(1)}_low_alarm" in flags
        }
        if bogus:
            row["dom_invalid"] = sorted(bogus)
            flags = {k for k in flags if not any(k.startswith(f"{b}_") for b in bogus)}
        if flags:
            row["alarms"] = sorted(flags)
        rows.append({k: val for k, val in row.items() if val is not None})
    want = args.get("interface")
    rows = [r for r in rows if r["interface"] == want] if want else rows
    return sorted(rows, key=lambda r: _port_sort(r["interface"]))


# --- environment -----------------------------------------------------------------------------------


def parse_environment(results: list[CommandResult], _args: CapArgs) -> dict[str, Any]:
    data = _data(results, "/system/subsystems") or {}
    alerts: list[str] = []
    fans: list[dict[str, Any]] = []
    psus: list[dict[str, Any]] = []
    temps: list[dict[str, Any]] = []
    subsystems: list[dict[str, Any]] = []
    for key, sub in sorted(data.items()):
        if not isinstance(sub, dict) or sub.get("state") == "empty":
            continue
        subsystems.append({"subsystem": key, "state": sub.get("state")})
        if sub.get("state") not in (None, "ready"):
            alerts.append(f"subsystem {key}: {sub.get('state')}")
        thermal = sub.get("thermal_state")
        if thermal not in (None, "safe", "normal"):
            alerts.append(f"subsystem {key}: thermal state {thermal}")
        for fan in (sub.get("fans") or {}).values():
            if not isinstance(fan, dict):
                continue
            row = {"fan": fan.get("name"), "status": fan.get("status"), "subsystem": key}
            if fan.get("rpm"):
                row["rpm"] = fan["rpm"]
            if fan.get("speed"):
                row["speed"] = fan["speed"]
            fans.append(row)
            if str(fan.get("status")).lower() not in ("ok", "normal"):
                alerts.append(f"fan {fan.get('name')}: {fan.get('status')}")
        for psu in (sub.get("power_supplies") or {}).values():
            if not isinstance(psu, dict):
                continue
            ident = psu.get("identity") or {}
            chars = psu.get("characteristics") or {}
            row = {
                "ps": psu.get("name"),
                "status": psu.get("status"),
                "description": ident.get("description"),
                "watts_now": chars.get("instantaneous_power"),
                "watts_max": chars.get("maximum_power"),
            }
            psus.append({k: val for k, val in row.items() if val is not None})
            if str(psu.get("status")).lower() not in ("ok",):
                alerts.append(f"power supply {psu.get('name')}: {psu.get('status')}")
        for t in (sub.get("temp_sensors") or {}).values():
            if not isinstance(t, dict) or t.get("temperature") is None:
                continue
            temps.append(
                {
                    "index": t.get("name"),
                    "position": t.get("location"),
                    "temperature": round(float(t["temperature"]) / 1000, 1),
                    "max_c": round(float(t.get("max") or 0) / 1000, 1),
                    "status": t.get("status"),
                }
            )
            if str(t.get("status")).lower() not in ("normal",):
                alerts.append(f"temperature {t.get('name')}: {t.get('status')}")
    out: dict[str, Any] = {"healthy": not alerts, "alerts": alerts}
    for key, rows in (
        ("fans", fans),
        ("power_supplies", psus),
        ("temperature", temps),
        ("subsystems", subsystems),
    ):
        if rows:
            out[key] = rows
    return out if len(out) > 2 else {}


# --- port channels ------------------------------------------------------------------------------------


def _lacp_bundled(status: Any) -> bool | None:
    state = str((status or {}).get("actor_state") or "")
    if not state:
        return None
    flags = dict(p.split(":", 1) for p in state.split(",") if ":" in p)
    return all(flags.get(f) == "1" for f in ("Sync", "Col", "Dist"))


def parse_port_channels(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    ifs = _ifaces(results)
    rows: list[dict[str, Any]] = []
    for name, v in ifs.items():
        if v.get("type") != "lag":
            continue
        members = []
        lacp_seen = False
        shut: list[str] = []
        for m in sorted(_ref_names(v.get("interfaces")), key=_port_sort):
            mv = ifs.get(m) or {}
            if mv.get("admin_state") == "down":
                shut.append(m)  # administratively shut: not expected to bundle
                continue
            bundled = _lacp_bundled(mv.get("lacp_status"))
            if bundled is None:
                bundled = mv.get("link_state") == "up"
            else:
                lacp_seen = True
            members.append({"port": m, "bundled": bool(bundled)})
        row: dict[str, Any] = {
            "name": name,
            "protocol": "lacp" if lacp_seen else "static",
            "members": members,
            "bundled_count": sum(1 for x in members if x["bundled"]),
            "up": str((v.get("bond_status") or {}).get("state")).lower() == "up",
        }
        if shut:
            row["admin_down_members"] = shut
        if v.get("description"):
            row["description"] = v["description"]
        rows.append(row)
    return sorted(rows, key=lambda r: _port_sort(r["name"]))


# --- L3 ----------------------------------------------------------------------------------------------


def parse_ip_interfaces(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows = []
    for name, v in _ifaces(results).items():
        if not v.get("ip4_address"):
            continue
        rows.append(
            {
                "name": name,
                "ip_address": v["ip4_address"],
                "status": v.get("link_state") or "unknown",
                "admin": v.get("admin_state"),
            }
        )
    return sorted(rows, key=lambda r: _port_sort(r["name"]))


def parse_routes(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    data = _data(results, "/system/vrfs/*/routes") or {}
    rows: list[dict[str, Any]] = []
    for vrf, r in _leaves(data, "prefix"):
        if r.get("address_family", "ipv4") != "ipv4":
            continue
        row: dict[str, Any] = {
            "code": r.get("from"),
            "prefix": r.get("prefix"),
            "distance": r.get("distance"),
            "metric": r.get("metric"),
            "next_hops": [],
        }
        if vrf not in (None, "default"):
            row["vrf"] = vrf
        rows.append(row)
    return rows


# --- logs / config ----------------------------------------------------------------------------------------

_SYSLOG_SEV: Final = {
    "0": "emerg", "1": "alert", "2": "crit", "3": "err",
    "4": "warning", "5": "notice", "6": "info", "7": "debug",
}  # fmt: skip


def build_logs(args: CapArgs) -> list[str]:
    n = max(1, min(int(args.get("lines") or 50), 1000))
    return [f"GET /logs/event?limit={n}&since=24%20hours%20ago"]


def parse_logs(results: list[CommandResult], args: CapArgs) -> str:
    """Newest-first journald entities -> chronological '<ts> <ident>-<sev>: msg' lines."""
    data = _data(results, "/logs/event") or {}
    lines: list[str] = []
    for e in data.get("entities", []) if isinstance(data, dict) else []:
        if not isinstance(e, dict):
            continue
        try:
            ts = datetime.fromtimestamp(int(e["__REALTIME_TIMESTAMP"]) / 1_000_000).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        except (KeyError, TypeError, ValueError):
            ts = str(e.get("SYSLOG_TIMESTAMP") or "").strip()
        sev = _SYSLOG_SEV.get(str(e.get("PRIORITY")), "info")
        ident = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "system"
        msg = " ".join(str(e.get("MESSAGE") or "").split())
        lines.append(f"{ts} {ident}-{sev}: {msg}")
    n = int(args.get("lines") or 50)
    return "\n".join(reversed(lines[:n]))


_SECRET_RES: Final = (
    re.compile(r"(?im)(\b(?:ciphertext|plaintext)\s+)\S+"),
    re.compile(r'(?im)(\bcommunity\s+)("[^"]*"|\S+)'),
    re.compile(r'(?im)(\bkey\s+)(?!ciphertext|plaintext)("[^"]*"|\S+)'),
)


def parse_running_config(results: list[CommandResult], _args: CapArgs) -> str:
    text = _text(results)
    for pat in _SECRET_RES:
        text = pat.sub(r"\1<redacted>", text)
    return text


def build_running_config(args: CapArgs) -> list[str]:
    if args.get("interface"):
        return [f"show running-config interface {args['interface']}"]
    return ["show running-config"]


class AosCxDriver(SwitchDriver):
    """AOS-CX (REST API + SSH CLI)."""

    platform = "aoscx"
    display_name = "HPE Aruba Networking AOS-CX — CX 6000 / 6100 / 6200 / 6300 / 8xxx"
    aliases = (
        "aos-cx",
        "arubacx",
        "aruba-cx",
        "cx",
        "cx6000",
        "cx6100",
        "cx6200",
        "cx6300",
        "6000",
        "6100",
        "6200",
        "6200f",
        "6300",
        "r8n85a",
        "r8n85b",
        "r9y03a",
        "jl724a",
        "jl724b",
        "aruba_aoscx",
    )
    netmiko_device_type = "aruba_aoscx"
    models = ("CX 6000 (R8N85A/B)", "CX 6200F (JL724A/B)", "CX 6100", "CX 6300")
    supported_transports = ("rest", "ssh")
    default_transport = "rest"
    cli_profile = CliProfile(
        prompt_re=re.compile(r"^[\w.\-]+(?:\([\w\-/]+\))?[#>]\s*$"),
        setup_commands=("no page",),
        error_re=re.compile(
            r"(?im)^\s*%?\s*(Invalid input.*|Command incomplete.*|Ambiguous command.*|"
            r"Unknown command.*)$"
        ),
    )
    interface_re = re.compile(rf"^{_IFACE}$")
    # Each REST/SSH session this server opens logs ~6 info lines (login, audit,
    # session start/stop), SSH logins log a vtysh "profiled CLI" error, and a
    # rejected request of ours logs an hpe-restd error. Ours, not the switch's.
    self_noise_log_re = re.compile(
        r"hpe-restd-\w+: Event\|46\d\d\||session=REST |http-uri=/rest/|"
        r"Removed session c\d+|session-c\d+\.scope|"
        r"vtysh_ovsdb_config\|ERR\|Cannot install the profiled CLI|"
        r"Error Serving HTTP Request \[/rest/"
    )
    blocked_read_commands = ("show tech", "show core-dump", "show crypto", "show user-list")
    notes = (
        "REST API (HTTPS 443, 'https-server vrf <vrf>'); self-signed certificates are "
        "pinned on first use. SSH is used for CLI reads (NTP, config, STP). Counters "
        "with value 0 are omitted by the switch and read as 0. No temperature thresholds "
        "or optic DOM readings are exposed; sensor and optic status flags are used."
    )

    def capabilities(self) -> dict[str, Capability]:
        detail_lean = (
            "name",
            "state",
            "up",
            "description",
            "mode",
            "speed_mbps",
            "duplex",
            "type",
            "trunk",
            "input_rate_bps",
            "output_rate_bps",
            "link_resets",
            "std_counters",
        )
        return {
            VERSION: Capability(
                VERSION,
                "single",
                lambda _a: [
                    "GET /system?attributes=hostname,platform_name,software_version,boot_time",
                    "GET /system/subsystems?attributes=product_info&depth=2",
                ],
                parse_version,
                lean_fields=(
                    "hostname",
                    "model",
                    "product_number",
                    "platform",
                    "software_version",
                    "serial",
                    "uptime",
                    "stack_members",
                ),
            ),
            INTERFACES: Capability(
                INTERFACES,
                "list",
                one(_IF_ALL),
                parse_interfaces,
                lean_fields=(
                    "name",
                    "status",
                    "speed_mbps",
                    "mode",
                    "type",
                    "trunk",
                    "description",
                ),
            ),
            INTERFACE_DETAIL: Capability(
                INTERFACE_DETAIL,
                "single",
                build_interface_detail,
                parse_interface_detail,
                lean_fields=detail_lean,
            ),
            INTERFACES_DETAIL: Capability(
                INTERFACES_DETAIL,
                "list",
                one(_IF_STATS),
                parse_all_interface_detail,
                lean_fields=detail_lean,
            ),
            VLANS: Capability(
                VLANS,
                "list",
                lambda _a: [
                    "GET /system/vlans?depth=2&attributes=id,name,admin,oper_state",
                    _IF_ALL.replace(
                        _IF_BASE, "name,type,applied_vlan_mode,applied_vlan_tag,applied_vlan_trunks"
                    ),
                ],
                parse_vlans,
                lean_fields=("vlan_id", "name", "state", "untagged", "tagged"),
            ),
            MAC_TABLE: Capability(
                MAC_TABLE,
                "list",
                one("GET /system/vlans/*/macs?depth=2&attributes=mac_addr,port,from"),
                parse_mac_table,
                name_field="port",
            ),
            LLDP_NEIGHBORS: Capability(
                LLDP_NEIGHBORS,
                "list",
                one(
                    "GET /system/interfaces/*/lldp_neighbors?depth=2"
                    "&attributes=chassis_id,port_id,neighbor_info"
                ),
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
                one("GET /system/interfaces?depth=2&attributes=name,pm_info"),
                parse_transceivers,
                name_field="interface",
            ),
            ENVIRONMENT: Capability(
                ENVIRONMENT,
                "single",
                one(
                    "GET /system/subsystems?depth=4"
                    "&attributes=name,type,state,fans,temp_sensors,power_supplies,thermal_state"
                ),
                parse_environment,
            ),
            PORT_CHANNELS: Capability(
                PORT_CHANNELS,
                "list",
                one(_IF_ALL),
                parse_port_channels,
            ),
            IP_INTERFACES: Capability(
                IP_INTERFACES,
                "list",
                one(_IF_ALL.replace(_IF_BASE, "name,type,ip4_address,admin_state,link_state")),
                parse_ip_interfaces,
            ),
            ARP: Capability(
                ARP,
                "list",
                one(
                    "GET /system/vrfs/*/neighbors?depth=2"
                    "&attributes=ip_address,mac,port,phy_port,state,from,address_family"
                ),
                parse_arp,
                name_field="ip",
            ),
            ROUTES: Capability(
                ROUTES,
                "list",
                one(
                    "GET /system/vrfs/*/routes?depth=2"
                    "&attributes=prefix,from,distance,metric,address_family"
                ),
                parse_routes,
                name_field="prefix",
            ),
            LOGS: Capability(LOGS, "text", build_logs, parse_logs),
            NTP: Capability(NTP, "text", one("show ntp status")),
            SPANNING_TREE: Capability(SPANNING_TREE, "text", one("show spanning-tree")),
            RUNNING_CONFIG: Capability(
                RUNNING_CONFIG, "text", build_running_config, parse_running_config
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


__all__ = ["AosCxDriver"]
