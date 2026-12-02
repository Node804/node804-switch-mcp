"""AOS-CX parsers against real (trimmed, scrubbed) REST responses.

Sources: CX 6200F 2-member stack on ML.10.13 ("core_*"), CX 6000 on PL.10.08
("tr3_*") and PL.10.16 ("tr4_*"), all via API v10.08.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from switch_mcp import analysis as an
from switch_mcp.drivers import base as caps
from switch_mcp.drivers.aoscx import AosCxDriver, build_logs, parse_version
from switch_mcp.transports.base import CommandResult

FIX = Path(__file__).parent / "fixtures" / "aoscx"
DRIVER = AosCxDriver()
CAPS = DRIVER.capabilities()


def fx(name: str) -> Any:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def r(command: str, fixture: str) -> CommandResult:
    data = fx(fixture)
    return CommandResult(command=command, output=json.dumps(data), data=data)


def parse(cap: str, results: list[CommandResult], args: dict[str, Any] | None = None) -> Any:
    parser = CAPS[cap].parse
    assert parser is not None
    return parser(results, args or {})


IF_CMD = "GET /system/interfaces?depth=2&attributes=x"


def test_version_on_a_stack() -> None:
    v = parse_version(
        [
            r("GET /system?attributes=hostname", "core_system.json"),
            r("GET /system/subsystems?attributes=product_info&depth=2", "core_product_info.json"),
        ]
    )
    assert v["hostname"] == "LF-TR1-CORE" and v["platform"] == "6200"
    assert v["software_version"] == "ML.10.13.1080"
    assert v["model"].startswith("6200F") and v["stack_members"] == 2
    assert "days" in v["uptime"]


def test_interfaces_lag_membership_and_media() -> None:
    rows = parse(caps.INTERFACES, [r(IF_CMD, "core_interfaces.json")])
    by = {x["name"]: x for x in rows}
    assert by["1/1/1"]["trunk"] == "lag1" and by["2/1/1"]["trunk"] == "lag1"
    assert by["1/1/1"]["speed_mbps"] == 1000 and by["1/1/1"]["up"]
    assert by["1/1/26"]["media_type"] == "10G"
    assert "vlan1" not in by  # SVIs are not ports
    assert by["lag1"]["up"] and by["lag1"]["speed_mbps"] == 2000


def test_zero_counters_are_omitted_by_the_switch() -> None:
    rows = parse(caps.INTERFACES_DETAIL, [r(IF_CMD, "tr4_interfaces.json")])
    by = {x["name"]: x for x in rows}
    crc_port = by["1/1/14"]["std_counters"]
    assert crc_port["in_crc"] > 0 and crc_port["in_errors"] >= crc_port["in_crc"]
    # A port WITH statistics: absent error counters read as 0 ...
    up = by["1/1/49"]["std_counters"]
    assert up["in_crc"] == 0 and up["in_packets"] > 0
    # ... a port with NO statistics (never up) has no counters at all: unknown, not clean.
    assert "std_counters" not in by["1/1/1"]


def test_port_channels_lacp_and_shut_members() -> None:
    rows = parse(caps.PORT_CHANNELS, [r(IF_CMD, "core_interfaces.json")])
    by = {x["name"]: x for x in rows}
    assert by["lag1"]["protocol"] == "lacp" and by["lag1"]["bundled_count"] == 2
    assert by["lag1"]["up"] and by["lag1"]["description"] == "OT Network to OT Firewall"
    # "Open LAG" with administratively shut members: not degraded.
    assert by["lag3"]["members"] == [] and by["lag3"]["admin_down_members"] == ["1/1/3", "2/1/3"]


def test_environment_stack_and_milli_degrees() -> None:
    env = parse(caps.ENVIRONMENT, [r("GET /system/subsystems?depth=4", "core_environment.json")])
    assert env["healthy"] is True and env["alerts"] == []
    assert len(env["fans"]) == 6 and len(env["power_supplies"]) == 2
    cpu = next(t for t in env["temperature"] if t["index"] == "1/1-CPU")
    assert 10 < cpu["temperature"] < 100  # converted from milli-degrees
    assert all(s["subsystem"] != "chassis,3" for s in env["subsystems"])  # empty slots skipped


def test_environment_flags_bad_status() -> None:
    data = fx("core_environment.json")
    first_fan = next(iter(data["chassis,1"]["fans"]))
    data["chassis,1"]["fans"][first_fan]["status"] = "fault"
    env = parse(
        caps.ENVIRONMENT,
        [CommandResult(command="GET /system/subsystems?depth=4", data=data)],
    )
    assert env["healthy"] is False and env["alerts"][0].startswith("fan ")


def test_transceivers_invalid_dom_is_not_an_alarm() -> None:
    rows = parse(caps.TRANSCEIVERS, [r(IF_CMD, "tr3_pm_info.json")])
    by = {x["interface"]: x for x in rows}
    assert "1/1/1" not in by  # copper port, no module
    pigtail = by["1/1/50"]
    assert pigtail["connector_status"] == "unsupported-allowed"
    assert "alarms" not in pigtail and "rx_power" in pigtail["dom_invalid"]
    issues = an.assess_port({"name": "1/1/50", "up": True}, optic=pigtail)
    assert [i["severity"] for i in issues] == ["info"]


def test_routes_and_arp_handle_both_nesting_shapes() -> None:
    v1008 = parse(
        caps.ROUTES, [r("GET /system/vrfs/*/routes?depth=2", "tr3_routes_v1008_shape.json")]
    )
    v1013 = parse(caps.ROUTES, [r("GET /system/vrfs/*/routes?depth=2", "core_routes.json")])
    for rows in (v1008, v1013):
        assert {x["prefix"] for x in rows} >= {"0.0.0.0/0"}
        assert all("vrf" not in x for x in rows)  # default VRF, never "0.0.0.0/0"
    arp = parse(caps.ARP, [r("GET /system/vrfs/*/neighbors?depth=2", "tr3_arp.json")])
    gw = next(x for x in arp if x["ip"] == "172.31.1.1")
    assert gw["interface"] == "1/1/49" and gw["l3_interface"] == "vlan1"
    assert gw["mac"] == "0000.5e00.0101" and "vrf" not in gw


def test_lldp_uses_management_ip_and_url_decoded_port() -> None:
    rows = parse(
        caps.LLDP_NEIGHBORS,
        [r("GET /system/interfaces/*/lldp_neighbors?depth=2", "core_lldp.json")],
    )
    core1 = next(x for x in rows if x["system_name"] == "LAF-5406Rzl2 Core-1")
    assert core1["local_port"] == "1/1/27"
    assert core1["management_address"] == "172.31.1.200"
    assert core1["port_id"] == "120" and core1["port_description"] == "D24"
    assert core1["chassis_id"] == "9418.82f7.8500"


def test_mac_table_and_filters() -> None:
    res = [r("GET /system/vlans/*/macs?depth=2", "tr3_macs.json")]
    rows = parse(caps.MAC_TABLE, res)
    assert rows and all(x["mac"] and x["port"] for x in rows)
    one = rows[0]
    assert parse(caps.MAC_TABLE, res, {"mac": one["mac"].replace(".", "")}) == [one]
    assert all(x["vlan"] == 1 for x in parse(caps.MAC_TABLE, res, {"vlan": 1}))


def test_vlans_membership_from_interfaces() -> None:
    rows = parse(
        caps.VLANS,
        [
            r("GET /system/vlans?depth=2", "tr3_vlans.json"),
            r(IF_CMD, "tr4_interfaces.json"),
        ],
    )
    by = {x["vlan_id"]: x for x in rows}
    assert set(by) >= {1, 10, 96, 2999}
    assert "1/1/1" in by[1]["untagged"]  # access port
    uplink = "1/1/49"  # native-untagged trunk, all VLANs allowed
    assert uplink in by[1]["untagged"] and uplink in by[10]["tagged"]


def test_logs_chronological_with_severity_and_self_noise() -> None:
    text = parse(caps.LOGS, [r("GET /logs/event?limit=50", "tr3_logs.json")], {"lines": 50})
    lines = text.splitlines()
    assert lines[0] <= lines[-1]  # oldest first
    assert any("-err: " in ln for ln in lines)
    summary = an.summarize_logs(text, ignore=DRIVER.self_noise_log_re)
    assert summary["by_severity"].get("err", 0) >= 1
    assert build_logs({"lines": 200}) == ["GET /logs/event?limit=200&since=24%20hours%20ago"]
    own = "2026-11-24 09:28:35 -vtysh-err: ovs|00004|vtysh_ovsdb_config|ERR|Cannot install the profiled CLI"
    assert DRIVER.self_noise_log_re is not None and DRIVER.self_noise_log_re.search(own)


def test_ntp_not_synchronized_cx_wording() -> None:
    state = an.ntp_state((FIX / "core_ntp_status.txt").read_text(encoding="utf-8"))
    assert state["synced"] is False
    synced = an.ntp_state("Synchronized to NTP Server 10.0.0.5 at stratum 3.")
    assert synced == {"synced": True, "peer": "10.0.0.5", "stratum": 3}


def test_running_config_redaction() -> None:
    text = parse(
        caps.RUNNING_CONFIG,
        [
            CommandResult(
                command="show running-config",
                output="user admin group administrators password ciphertext AQBapXYZ\n"
                "radius-server host 10.0.0.5 key plaintext s3cret\n"
                "snmp-server community public",
            )
        ],
    )
    assert "AQBapXYZ" not in text and "s3cret" not in text and "public" not in text
    assert text.count("<redacted>") == 3


def test_lldp_endpoints_are_not_uplinks() -> None:
    from switch_mcp.tools.diagnostics import _is_netdev

    pc = {"system_name": "PF4L9VE6", "system_capabilities": " ", "management_address": None}
    phone = {"system_name": "MP56", "system_capabilities": "Bridge, Telephone"}
    pager = {"system_capabilities": "Telephone, Station", "management_address": "10.0.0.7"}
    switch = {"system_capabilities": "Bridge, Router", "management_address": "10.0.0.1"}
    fs_switch = {"management_address": "10.0.0.2"}  # FSOS rows carry no capability string
    assert not any(_is_netdev(n) for n in (pc, phone, pager))
    assert _is_netdev(switch) and _is_netdev(fs_switch)
