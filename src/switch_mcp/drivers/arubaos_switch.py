"""HPE/Aruba ArubaOS-Switch driver (ProCurve heritage: 5400R zl2, 3810, 2930F/M, 2540).

Not AOS-CX (6000/8000 series), which has a different CLI and needs its own driver.

SSH only. ArubaOS-Switch shows a "Press any key to continue" banner at login,
paints the screen with VT100 escapes, and pages output unless ``no page`` is
sent; hostnames may contain spaces. The account is used at the level it logs in
at: operator (``>``) covers most reads, ``show running-config`` needs manager.

Parsers were written against a live 5406Rzl2 on KB.16.01.0007.

Ports: ``A1`` (chassis slot+port), ``1/A1`` (stacked chassis), ``1`` / ``1/1``
(fixed / stacked fixed), trunks ``Trk<N>``. Trunk members show as ``E1-Trk1``
in port tables. MACs (``aabbcc-ddeeff``) are normalized to ``aaaa.bbbb.cccc``.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Final

from ..analysis import normalize_mac
from ..parsing import snake, split_blocks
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

_PORT: Final = r"(?:\d{1,2}/)?(?:[A-Za-z]\d{1,2}|\d{1,3})"
_IFACE: Final = rf"(?:{_PORT}|[Tt]rk\d{{1,3}}|oobm|mgmt)"
_ARUBA_MAC: Final = r"[0-9a-fA-F]{6}-[0-9a-fA-F]{6}"


def _text(results: list[CommandResult]) -> str:
    return "\n".join(r.output for r in results if r.output)


def _by_command(results: list[CommandResult], prefix: str) -> str:
    return "\n".join(r.output for r in results if r.command.startswith(prefix) and r.output)


def _int(value: str | None) -> int | None:
    """'1,946,338' -> 1946338; truncated ('2,527,...') or blank -> None."""
    v = (value or "").strip()
    if not v or "..." in v:
        return None
    try:
        return int(v.replace(",", ""))
    except ValueError:
        return None


def _kv_columns(text: str) -> dict[str, str]:
    """'Key : value' pairs, including two-column lines ('A : 1     B : 2')."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        for part in re.split(r"(?:\s{3,}|\t+)(?=[A-Za-z][\w /()%\-.#+]{0,40}?\s*:)", line.strip()):
            key, sep, value = part.partition(":")
            if not sep or not key.strip():
                continue
            k = snake(key)
            if k and k not in out:
                out[k] = value.strip()
    return out


def _port_name(raw: str) -> tuple[str, str | None]:
    """'E1-Trk1' -> ('E1', 'Trk1')."""
    m = re.match(r"^(\S+?)-(Trk\d+)$", raw, re.IGNORECASE)
    return (m.group(1), m.group(2)) if m else (raw, None)


def _mode_speed(mode: str) -> tuple[int | None, str | None]:
    """'1000FDx' -> (1000, 'full'); '10GigFD' -> (10000, 'full'); '100HDx' -> (100, 'half')."""
    m = re.match(r"(?i)^(\d+(?:\.\d+)?)(Gig)?([FH])D", mode)
    if not m:
        return None, None
    mbps = float(m.group(1)) * (1000 if m.group(2) else 1)
    return int(mbps), "full" if m.group(3).upper() == "F" else "half"


def _media_type(port_type: str) -> str | None:
    """Port Type column -> a media string the OS-agnostic speed check understands."""
    t = port_type.upper()
    if "10GBE" in t or "SFP+" in t or "XGT" in t:
        return "10G"
    if "1000" in t or "1G" in t:
        return "1000BASE"
    return None


# --- version -------------------------------------------------------------------


def parse_version(results: list[CommandResult], _args: CapArgs | None = None) -> dict[str, Any]:
    """``show system`` + ``show modules``."""
    text = _text(results)
    kv = _kv_columns(_by_command(results, "show system") or text)
    out: dict[str, Any] = {}
    for src, dst in (
        ("system_name", "hostname"),
        ("software_revision", "software_version"),
        ("serial_number", "serial"),
        ("up_time", "uptime"),
        ("rom_version", "rom_version"),
        ("base_mac_addr", "base_mac"),
        ("system_location", "location"),
    ):
        if kv.get(src):
            out[dst] = kv[src]
    m = re.search(r"(?im)^\s*Chassis:\s*(\S+)\s+(\S+)", text)
    if m:
        out["model"] = m.group(1)
        out["product_number"] = m.group(2)
    return out


# --- interfaces ------------------------------------------------------------------

_BRIEF_RE: Final = re.compile(
    r"^\s*(?P<port>\S+)\s+(?P<type>\S*)\s*\|\s*(?P<intrusion>\S+)\s+(?P<enabled>Yes|No)\s+"
    r"(?P<status>Up|Down)\s+(?P<mode>\S+)\s+(?P<mdi>\S+)\s+(?P<flow>\S+)",
    re.IGNORECASE,
)
_NAME_RE: Final = re.compile(rf"^\s*(?P<port>{_IFACE})\s+(?P<type>\S+)(?:\s+(?P<name>\S.*?))?\s*$")
_COUNTER_ROW_RE: Final = re.compile(
    r"^\s*(?P<port>\S+)\s+(?P<bytes>[\d,.]+)\s+(?P<frames>[\d,.]+)\s+(?P<err_rx>[\d,.]+)\s+"
    r"(?P<drops_tx>[\d,.]+)\s+(?P<flow>\S+)"
)


def _names(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = _NAME_RE.match(line)
        if m and m.group("name") and not set(m.group("type")) <= {"-"}:
            out[m.group("port")] = m.group("name")
    return out


def _brief_rows(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = _BRIEF_RE.match(line)
        if not m:
            continue
        name, trunk = _port_name(m.group("port"))
        speed, duplex = _mode_speed(m.group("mode"))
        row: dict[str, Any] = {
            "name": name,
            "status": m.group("status").lower(),
            "up": m.group("status").lower() == "up",
            "enabled": m.group("enabled").lower() == "yes",
            "mode": m.group("mode"),
            "type": m.group("type"),
        }
        if trunk:
            row["trunk"] = trunk
        if speed is not None:
            row["speed_mbps"] = speed
            row["duplex"] = duplex
        rows.append(row)
    return rows


def parse_interfaces(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows = _brief_rows(_by_command(results, "show interfaces brief"))
    names = _names(_by_command(results, "show name"))
    for row in rows:
        if names.get(row["name"]):
            row["description"] = names[row["name"]]
    return rows


def parse_all_interface_detail(
    results: list[CommandResult], _args: CapArgs
) -> list[dict[str, Any]]:
    """Port status + the all-ports counter table (Errors Rx, Drops Tx)."""
    rows = parse_interfaces(results, _args)
    counters: dict[str, dict[str, int]] = {}
    table = "\n".join(r.output for r in results if r.command == "show interfaces" and r.output)
    for line in table.splitlines():
        m = _COUNTER_ROW_RE.match(line)
        if not m:
            continue
        name, _trunk = _port_name(m.group("port"))
        std: dict[str, int] = {}
        for key, group in (
            ("in_errors", "err_rx"),
            ("out_discards", "drops_tx"),
            ("total_frames", "frames"),
        ):
            value = _int(m.group(group))
            if value is not None:
                std[key] = value
        counters[name] = std
    for row in rows:
        media = _media_type(str(row.get("type", "")))
        if media:
            row["media_type"] = media
        port_std = counters.get(row["name"])
        if port_std:
            frames = port_std.pop("total_frames", None)
            if frames is not None:
                # Rx+Tx combined; good enough as the ratio denominator.
                port_std["in_packets"] = port_std["out_packets"] = frames
            row["std_counters"] = port_std
    return rows


_DETAIL_STD: Final = {
    "fcs_rx": "in_crc",
    "total_rx_errors": "in_errors",
    "runts_rx": "in_runts",
    "giants_rx": "in_giants",
    "drops_tx": "out_discards",
    "discard_rx": "in_discards",
    "unicast_rx": "in_packets",
    "unicast_tx": "out_packets",
}


def parse_interface_detail(results: list[CommandResult], args: CapArgs) -> dict[str, Any]:
    """``show interfaces <port>`` (+ ``show interfaces brief <port>``)."""
    detail_text = "\n".join(
        r.output
        for r in results
        if r.command.startswith("show interfaces ") and "brief" not in r.command and r.output
    )
    kv = _kv_columns(detail_text)
    if not kv:
        return {}
    out: dict[str, Any] = {"name": args.get("interface")}
    brief = _brief_rows(_by_command(results, "show interfaces brief"))
    if brief:
        out.update({k: v for k, v in brief[0].items() if k != "name"})
    if kv.get("name"):
        out["description"] = kv["name"]
    if kv.get("mac_address"):
        out["mac"] = normalize_mac(kv["mac_address"]) or kv["mac_address"]
    if kv.get("link_status"):
        out["state"] = kv["link_status"]
        out["up"] = kv["link_status"].lower() == "up"
    counters = {k: n for k, v in kv.items() if (n := _int(v)) is not None}
    out["counters"] = counters
    out["std_counters"] = {std: counters[k] for k, std in _DETAIL_STD.items() if k in counters}
    for direction in ("rx", "tx"):
        for unit, mult in (("bps", 1), ("kbps", 1000)):
            v = _int(kv.get(f"total_{direction}_{unit}"))
            if v is not None:
                key = "input_rate_bps" if direction == "rx" else "output_rate_bps"
                out[key] = v * mult
    media = _media_type(str(out.get("type", "")))
    if media:
        out["media_type"] = media
    return out


# --- vlans ---------------------------------------------------------------------------

_VLAN_RE: Final = re.compile(
    r"^\s*(?P<id>\d{1,4})\s+(?P<name>.+?)\s*\|\s*(?P<status>\S+)\s+(?P<voice>Yes|No)\s+"
    r"(?P<jumbo>Yes|No)(?:\s+(?P<mode>\S+))?",
    re.IGNORECASE,
)
_VLAN_PORT_BLOCK_RE: Final = re.compile(r"(?i)VLAN Information - for ports\s+(\S+)")


def parse_vlans(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    vlans: dict[int, dict[str, Any]] = {}
    for line in _by_command(results, "show vlans").splitlines():
        m = _VLAN_RE.match(line)
        if m:
            vid = int(m.group("id"))
            vlans[vid] = {
                "vlan_id": vid,
                "name": m.group("name").strip(),
                "state": m.group("status"),
                "voice": m.group("voice").lower() == "yes",
                "jumbo": m.group("jumbo").lower() == "yes",
                "untagged": [],
                "tagged": [],
            }
    for m, block in split_blocks(_by_command(results, "show vlan ports"), _VLAN_PORT_BLOCK_RE):
        port = m.group(1)
        for line in block.splitlines():
            vm = _VLAN_RE.match(line)
            if not vm or not vm.group("mode"):
                continue
            vid = int(vm.group("id"))
            row = vlans.setdefault(
                vid,
                {"vlan_id": vid, "name": vm.group("name").strip(), "untagged": [], "tagged": []},
            )
            key = "untagged" if vm.group("mode").lower().startswith("untag") else "tagged"
            if port not in row[key]:
                row[key].append(port)
    return [vlans[k] for k in sorted(vlans)]


# --- mac / arp ------------------------------------------------------------------------

_MAC_ROW_RE: Final = re.compile(
    rf"^\s*(?P<mac>{_ARUBA_MAC})\s+(?P<port>\S+)\s+(?P<vlan>\d{{1,4}})\s*$"
)
_ARP_ROW_RE: Final = re.compile(
    rf"^\s*(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<mac>{_ARUBA_MAC})\s+(?P<type>\S+)\s+(?P<port>\S+)?\s*$"
)


def parse_mac_table(results: list[CommandResult], args: CapArgs) -> list[dict[str, Any]]:
    want_mac = normalize_mac(str(args.get("mac") or ""))
    want_if = args.get("interface")
    want_vlan = args.get("vlan")
    rows: list[dict[str, Any]] = []
    for line in _text(results).splitlines():
        m = _MAC_ROW_RE.match(line)
        if not m:
            continue
        vlan, mac, port = int(m.group("vlan")), normalize_mac(m.group("mac")), m.group("port")
        if want_mac and mac != want_mac:
            continue
        if want_if and port.lower() != str(want_if).lower():
            continue
        if want_vlan is not None and vlan != int(want_vlan):
            continue
        rows.append({"vlan": vlan, "mac": mac, "port": port, "type": "dynamic"})
    return rows


def parse_arp(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in _text(results).splitlines():
        m = _ARP_ROW_RE.match(line)
        if m:
            rows.append(
                {
                    "ip": m.group("ip"),
                    "mac": normalize_mac(m.group("mac")),
                    "type": m.group("type"),
                    "interface": m.group("port") or "",
                }
            )
    return rows


# --- lldp -------------------------------------------------------------------------------

_LLDP_BLOCK_RE: Final = re.compile(r"^\s*Local Port\s*:\s*(\S+)")
_LLDP_KEYS: Final = {
    "chassisid": "chassis_id",
    "chassistype": "chassis_type",
    "portid": "port_id",
    "porttype": "port_type",
    "sysname": "system_name",
    "system_descr": "system_description",
    "portdescr": "port_description",
    "pvid": "pvid",
    "system_capabilities_enabled": "system_capabilities",
}


def parse_lldp(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for m, block in split_blocks(_text(results), _LLDP_BLOCK_RE):
        main = block.split("MED Information")[0].split("Poe Plus Information")[0]
        kv: dict[str, str] = {}
        for line in main.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                kv.setdefault(snake(key), value.strip())
        row: dict[str, Any] = {"local_port": m.group(1)}
        for src, dst in _LLDP_KEYS.items():
            if kv.get(src):
                row[dst] = kv[src]
        if row.get("chassis_id"):
            mac = normalize_mac(row["chassis_id"])
            if mac:
                row["chassis_id"] = mac
        addr = re.search(r"(?is)Remote Management Address.*?Address\s*:\s*(\S+)", main)
        if addr:
            row["management_address"] = addr.group(1)
        row.setdefault("system_name", row.get("chassis_id", ""))
        rows.append(row)
    return rows


# --- transceivers -------------------------------------------------------------------------

_XCVR_BLOCK_RE: Final = re.compile(r"^\s*Transceiver in\s+(\S+)")
_DDM_KEYS: Final = {
    "temperature": "temperature_c",
    "voltage": "voltage_v",
    "tx_bias": "current_ma",
    "tx_power": "tx_power_dbm",
    "rx_power": "rx_power_dbm",
}


def parse_transceivers(results: list[CommandResult], args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for m, block in split_blocks(_text(results), _XCVR_BLOCK_RE):
        kv: dict[str, str] = {}
        for line in block.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                kv.setdefault(snake(key), value.strip())
        row: dict[str, Any] = {"interface": m.group(1)}
        for src, dst in (
            ("type", "type"),
            ("model", "part_number"),
            ("serial_number", "serial"),
            ("wavelength", "wavelength"),
            ("diagnostic_support", "diagnostics"),
        ):
            if kv.get(src):
                row[dst] = kv[src]
        ddm: dict[str, float] = {}
        for src, dst in _DDM_KEYS.items():
            raw = kv.get(src, "")
            nums = re.findall(r"-?\d+(?:\.\d+)?", raw.split(",")[-1] if "dbm" in dst else raw)
            if nums:
                ddm[dst] = float(nums[0])
        if ddm:
            row["ddm"] = ddm
        alarms = [
            ln.strip()
            for ln in block.splitlines()
            if re.search(r"(?i)\b(alarm|warning)\b", ln) and ":" in ln
        ]
        if alarms:
            row["alarms"] = alarms
        rows.append(row)
    want = args.get("interface")
    return [r for r in rows if r["interface"] == want] if want else rows


# --- environment --------------------------------------------------------------------------

_FAN_RE: Final = re.compile(r"^\s*(?P<fan>[\w\-/]+)\s*\|\s*(?P<state>[^|]+?)\s*\|\s*(?P<fail>\d+)")
_PSU_RE: Final = re.compile(
    r"^\s*(?P<ps>\d+)\s+(?P<model>\S+)\s+(?P<serial>\S+)\s+(?P<state>.+?)\s{2,}"
    r"(?P<acdc>(?:AC|DC|--).*?)\s+(?P<watts>\d+)\s*$"
)
_PSU_EMPTY_RE: Final = re.compile(r"^\s*(?P<ps>\d+)\s+(?P<state>Not Present)\b", re.IGNORECASE)
_TEMP_RE: Final = re.compile(
    r"^\s*(?P<sensor>\S+)\s+(?P<cur>\d+)C\s+(?P<max>\d+)C\s+(?P<min>\d+)C\s+(?P<thr>\d+)C\s+"
    r"(?P<over>\S+)"
)
_MODULE_SLOT_RE: Final = re.compile(r"^\s*(MM\d|[A-Z]|\d+/[A-Z]|\d+/MM\d)\s")
_MODULE_OK: Final = {"up", "active", "standby", "ready"}


def _parse_modules(text: str) -> list[dict[str, Any]]:
    """Fixed-width module table, sliced at the header's column positions (descriptions
    are truncated with '...' and may run into the serial column)."""
    lines = text.splitlines()
    head = next((ln for ln in lines if "Serial Number" in ln and "Status" in ln), None)
    if head is None:
        return []
    c_desc, c_serial, c_status = head.index("Module"), head.index("Serial"), head.index("Status")
    rows: list[dict[str, Any]] = []
    for line in lines:
        if not _MODULE_SLOT_RE.match(line) or len(line) <= c_status:
            continue
        status = line[c_status:].split()
        rows.append(
            {
                "slot": line[:c_desc].strip(),
                "description": line[c_desc:c_serial].strip(),
                "serial": line[c_serial:c_status].strip(),
                "status": status[0] if status else "",
            }
        )
    return rows


def parse_environment(results: list[CommandResult], _args: CapArgs) -> dict[str, Any]:
    alerts: list[str] = []
    fans: list[dict[str, Any]] = []
    for line in _by_command(results, "show system fans").splitlines():
        m = _FAN_RE.match(line)
        if m and m.group("fan").lower() != "num":
            state = m.group("state")
            fans.append({"fan": m.group("fan"), "state": state, "failures": int(m.group("fail"))})
            if "ok" not in state.lower():
                alerts.append(f"fan {m.group('fan')}: {state}")
    psus: list[dict[str, Any]] = []
    for line in _by_command(results, "show system power-supply").splitlines():
        m = _PSU_RE.match(line)
        if m:
            ps_state = m.group("state").strip()
            psus.append(
                {
                    "ps": m.group("ps"),
                    "model": m.group("model"),
                    "serial": m.group("serial"),
                    "state": ps_state,
                    "input": m.group("acdc").strip(),
                    "watts": int(m.group("watts")),
                }
            )
            if not ps_state.lower().startswith("powered"):
                alerts.append(f"power supply {m.group('ps')}: {ps_state}")
            continue
        e = _PSU_EMPTY_RE.match(line)
        if e:
            psus.append({"ps": e.group("ps"), "state": e.group("state")})
    temps: list[dict[str, Any]] = []
    for line in _by_command(results, "show system temperature").splitlines():
        m = _TEMP_RE.match(line)
        if not m or m.group("cur") == m.group("thr") == "0":
            continue  # all-zero rows: this hardware/firmware doesn't report the sensor
        temps.append(
            {
                "index": m.group("sensor"),
                "temperature": m.group("cur"),
                "upper_alarm": m.group("thr"),
                "max_c": int(m.group("max")),
                "min_c": int(m.group("min")),
                "over_temp": m.group("over"),
            }
        )
        if m.group("over").upper() != "NO":
            alerts.append(f"temperature {m.group('sensor')}: over threshold")
    modules = _parse_modules(_by_command(results, "show modules"))
    for mod in modules:
        if mod["status"].lower() not in _MODULE_OK:
            alerts.append(f"module {mod['slot']} ({mod['description']}): {mod['status']}")
    out: dict[str, Any] = {"healthy": not alerts, "alerts": alerts}
    for key, rows in (
        ("fans", fans),
        ("power_supplies", psus),
        ("temperature", temps),
        ("modules", modules),
    ):
        if rows:
            out[key] = rows
    return out if len(out) > 2 else {}


# --- port channels ----------------------------------------------------------------------

_TRUNK_RE: Final = re.compile(
    r"^\s*(?P<port>\S+)\s*\|\s*(?P<name>.*?)\s+(?P<type>\S+)\s*\|\s*(?P<group>Trk\d+)\s+"
    r"(?P<proto>\S+)",
    re.IGNORECASE,
)
_LACP_RE: Final = re.compile(
    r"^\s*(?P<port>\S+)\s+(?P<enabled>Active|Passive|Disabled)\s+(?P<group>\S+)\s+"
    r"(?P<status>Up|Down)\s+(?P<partner>Yes|No)\s+(?P<lacp>\S+)",
    re.IGNORECASE,
)


def parse_port_channels(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    lacp = {
        m.group("port"): m.groupdict()
        for line in _by_command(results, "show lacp").splitlines()
        if (m := _LACP_RE.match(line))
    }
    link = {r["name"]: r["up"] for r in _brief_rows(_by_command(results, "show interfaces brief"))}
    groups: dict[str, dict[str, Any]] = {}
    for line in _by_command(results, "show trunks").splitlines():
        m = _TRUNK_RE.match(line)
        if not m:
            continue
        name = m.group("group")
        proto = m.group("proto")
        g = groups.setdefault(
            name, {"name": name, "mode": proto, "protocol": proto.lower(), "members": []}
        )
        port = m.group("port")
        lp = lacp.get(port)
        if lp is not None:
            bundled = lp["lacp"].lower() == "success" and lp["status"].lower() == "up"
        else:
            bundled = bool(link.get(port))
        member: dict[str, Any] = {"port": port, "bundled": bundled}
        if lp is not None:
            member["lacp_status"] = lp["lacp"]
            member["partner"] = lp["partner"].lower() == "yes"
        if m.group("name").strip():
            member["description"] = m.group("name").strip()
        g["members"].append(member)
    rows = list(groups.values())
    for row in rows:
        row["bundled_count"] = sum(1 for mbr in row["members"] if mbr["bundled"])
        row["up"] = row["bundled_count"] > 0
    return rows


# --- L3 -------------------------------------------------------------------------------------

_IP_ROW_RE: Final = re.compile(
    r"^\s*(?P<name>\S.*?)\s*\|\s*(?P<config>\S+)(?:\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+"
    r"(?P<mask>\d+\.\d+\.\d+\.\d+))?"
)
_ROUTE_RE: Final = re.compile(
    # Gateway may be a VLAN name with spaces ("OT Network"); type is lowercase.
    r"^\s*(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+)\s+(?P<gw>\S.*?)\s+(?:(?P<vlan>\d+)\s+)?"
    r"(?P<type>[a-z]+)\s+(?:(?P<sub>[a-z][\w-]*)\s+)?(?P<metric>\d+)\s+(?P<dist>\d+)\s*$"
)


def _prefix_len(mask: str) -> int:
    return sum(bin(int(o)).count("1") for o in mask.split("."))


def parse_ip_interfaces(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    in_table = False
    for line in _text(results).splitlines():
        if re.match(r"^\s*-{5,}\s*\+", line):
            in_table = True
            continue
        if not in_table:
            continue
        m = _IP_ROW_RE.match(line)
        if not m:
            continue
        row: dict[str, Any] = {"name": m.group("name"), "config": m.group("config")}
        if m.group("ip"):
            row["ip_address"] = f"{m.group('ip')}/{_prefix_len(m.group('mask'))}"
            row["status"] = "up"
        else:
            row["status"] = m.group("config").lower()
        rows.append(row)
    return rows


def parse_routes(results: list[CommandResult], _args: CapArgs) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in _text(results).splitlines():
        m = _ROUTE_RE.match(line)
        if not m:
            continue
        rtype, gw = m.group("type"), m.group("gw")
        row: dict[str, Any] = {"code": rtype, "prefix": m.group("prefix"), "next_hops": []}
        if m.group("sub"):
            row["sub_type"] = m.group("sub")
        if m.group("vlan"):
            row["vlan"] = int(m.group("vlan"))
        if rtype == "connected":
            row["connected"] = gw
        elif gw == "reject":
            row["reject"] = True
        else:
            row["next_hops"].append(
                {"via": gw, "distance": int(m.group("dist")), "metric": int(m.group("metric"))}
            )
        rows.append(row)
    return rows


# --- logs / ntp / config ------------------------------------------------------------------

_LOG_RE: Final = re.compile(
    r"^(?P<sev>[IWEMD])\s+(?P<date>\d\d/\d\d/\d\d)\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<id>\d+)\s+"
    r"(?P<module>[\w\-]+):\s*(?P<msg>.*)$"
)
_SEV: Final = {"I": "info", "W": "warning", "E": "err", "M": "crit", "D": "debug"}


def build_logs(_args: CapArgs) -> list[str]:
    # The full buffer can be ~20k lines (30 s over SSH); filter to today + yesterday.
    today = datetime.now()
    return [f"show logging -r {(today - timedelta(days=d)).strftime('%m/%d/%y')}" for d in (0, 1)]


def parse_logs(results: list[CommandResult], args: CapArgs) -> str:
    """Newest-first, wrapped event log -> chronological '<date> <time> <module>-<sev>: msg'."""
    events: list[str] = []
    for line in _text(results).splitlines():
        m = _LOG_RE.match(line)
        if m:
            events.append(
                f"{m.group('date')} {m.group('time')} {m.group('module')}-"
                f"{_SEV[m.group('sev')]}: {m.group('msg').strip()}"
            )
        elif events and line.startswith(" ") and line.strip() and not line.strip().startswith("-"):
            events[-1] += " " + " ".join(line.split())
    n = int(args.get("lines") or 50)
    return "\n".join(reversed(events[:n]))


_SECRET_RES: Final = (
    re.compile(r'(?im)(\bcommunity\s+)("[^"]*"|\S+)'),
    re.compile(r'(?im)(\bkey\s+)("[^"]*"|\S+)'),
    re.compile(r"(?im)^(\s*password\s+\S+(?:\s+user-name\s+\S+)?\s+\S+\s+)(\S+)"),
    re.compile(r'(?im)(\bsecret\s+)("[^"]*"|\S+)'),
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


class ArubaOsSwitchDriver(SwitchDriver):
    """ArubaOS-Switch (HPE/Aruba ProVision / ProCurve OS)."""

    platform = "arubaos-switch"
    display_name = "HPE/Aruba ArubaOS-Switch (ProVision) — 5400R zl2 / 3810 / 2930F/M / 2540"
    aliases = (
        "aruba",
        "arubaos",
        "procurve",
        "provision",
        "hp-procurve",
        "5406rzl2",
        "5412rzl2",
        "5400r",
        "3810",
        "2930f",
        "2930m",
        "2540",
        "2530",
        "hp_procurve",
        "aruba_osswitch",
        "aruba_procurve",
    )
    netmiko_device_type = "hp_procurve"
    models = ("5406R zl2", "5412R zl2", "3810M", "2930F", "2930M", "2540")
    supported_transports = ("ssh",)
    default_transport = "ssh"
    cli_profile = CliProfile(
        # Hostnames may contain spaces ("LAF-5406Rzl2 Core-1# ").
        prompt_re=re.compile(r"^[\w.\-][\w.\- ]{0,62}(?:\([\w\-/]+\))?[#>]\s*$"),
        setup_commands=("no page", "terminal width 511"),
        error_re=re.compile(
            r"(?im)^\s*(Invalid input:.*|Unknown command.*|Incomplete input.*|"
            r"Ambiguous input.*|Command not available.*|Module not present for port.*)$"
        ),
        continue_re=re.compile(r"(?i)press any key to continue"),
        require_privileged=False,
    )
    interface_re = re.compile(rf"^{_IFACE}$")
    blocked_read_commands = ("show crypto", "show password", "show tech", "show config")
    notes = (
        "SSH only. An operator-level account covers most reads; get_running_config needs "
        "manager (community strings and keys are redacted). Logs cover today and "
        "yesterday. Not for AOS-CX switches."
    )

    def capabilities(self) -> dict[str, Capability]:
        brief_and_names = ["show interfaces brief", "show name"]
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
            "std_counters",
        )
        return {
            VERSION: Capability(
                VERSION,
                "single",
                lambda _a: ["show system", "show modules"],
                parse_version,
                lean_fields=(
                    "hostname",
                    "model",
                    "product_number",
                    "software_version",
                    "serial",
                    "uptime",
                    "rom_version",
                ),
            ),
            INTERFACES: Capability(
                INTERFACES,
                "list",
                lambda _a: brief_and_names,
                parse_interfaces,
                lean_fields=("name", "status", "mode", "type", "trunk", "description"),
            ),
            INTERFACE_DETAIL: Capability(
                INTERFACE_DETAIL,
                "single",
                lambda a: [
                    f"show interfaces {a['interface']}",
                    f"show interfaces brief {a['interface']}",
                ],
                parse_interface_detail,
                lean_fields=detail_lean,
            ),
            INTERFACES_DETAIL: Capability(
                INTERFACES_DETAIL,
                "list",
                lambda _a: [*brief_and_names, "show interfaces"],
                parse_all_interface_detail,
                lean_fields=detail_lean,
            ),
            VLANS: Capability(
                VLANS,
                "list",
                lambda _a: ["show vlans", "show vlan ports all detail"],
                parse_vlans,
                lean_fields=("vlan_id", "name", "state", "untagged", "tagged"),
            ),
            MAC_TABLE: Capability(
                MAC_TABLE,
                "list",
                one("show mac-address"),
                parse_mac_table,
                name_field="port",
                header_re=re.compile(r"MAC Address\s+Port\s+VLAN"),
            ),
            LLDP_NEIGHBORS: Capability(
                LLDP_NEIGHBORS,
                "list",
                one("show lldp info remote-device all"),
                parse_lldp,
                name_field="system_name",
                header_re=re.compile(r"LLDP Remote Device Information"),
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
                one("show interfaces transceiver detail"),
                parse_transceivers,
                name_field="interface",
            ),
            ENVIRONMENT: Capability(
                ENVIRONMENT,
                "single",
                lambda _a: [
                    "show system fans",
                    "show system power-supply",
                    "show system temperature",
                    "show modules",
                ],
                parse_environment,
            ),
            PORT_CHANNELS: Capability(
                PORT_CHANNELS,
                "list",
                lambda _a: ["show trunks", "show lacp", "show interfaces brief"],
                parse_port_channels,
                header_re=re.compile(r"Port\s+\|\s+Name"),
            ),
            SPANNING_TREE: Capability(SPANNING_TREE, "text", one("show spanning-tree")),
            IP_INTERFACES: Capability(IP_INTERFACES, "list", one("show ip"), parse_ip_interfaces),
            ARP: Capability(
                ARP,
                "list",
                one("show arp"),
                parse_arp,
                name_field="ip",
                header_re=re.compile(r"IP Address\s+MAC Address"),
            ),
            ROUTES: Capability(
                ROUTES, "list", one("show ip route"), parse_routes, name_field="prefix"
            ),
            LOGS: Capability(LOGS, "text", build_logs, parse_logs),
            RUNNING_CONFIG: Capability(
                RUNNING_CONFIG, "text", build_running_config, parse_running_config
            ),
            NTP: Capability(NTP, "text", one("show ntp status")),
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


__all__ = ["ArubaOsSwitchDriver"]
