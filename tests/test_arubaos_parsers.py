"""ArubaOS-Switch parsers against real (trimmed, scrubbed) 5406Rzl2 KB.16.01 captures."""

from __future__ import annotations

from pathlib import Path

import pytest

from switch_mcp import analysis as an
from switch_mcp.drivers import base as caps
from switch_mcp.drivers import get_driver
from switch_mcp.drivers.arubaos_switch import ArubaOsSwitchDriver, build_logs
from switch_mcp.transports.base import CommandResult
from switch_mcp.transports.ssh import _ANSI_NEWLINE_RE, _ANSI_RE

FIX = Path(__file__).parent / "fixtures" / "arubaos_switch"
DRIVER = ArubaOsSwitchDriver()
CAPS = DRIVER.capabilities()


def r(command: str, fixture: str) -> CommandResult:
    return CommandResult(command=command, output=(FIX / fixture).read_text(encoding="utf-8"))


def parse(cap: str, results: list[CommandResult], args: dict[str, object] | None = None):  # type: ignore[no-untyped-def]
    parser = CAPS[cap].parse
    assert parser is not None
    return parser(results, args or {})


def test_registry_aliases() -> None:
    for alias in ("arubaos-switch", "5406rzl2", "procurve", "Aruba"):
        driver = get_driver(alias)
        assert driver is not None and driver.platform == "arubaos-switch"


def test_prompt_with_space_in_hostname_and_escapes() -> None:
    raw = (
        "\x1b[1;232r\x1b[1000;1H\x1b[232;1H\x1b[2K\x1b[1000;1H\x1b[?25h\x1b[1000;1H"
        "\x1b[232;1HLAF-5406Rzl2 Core-1# \x1b[1000;1H\x1b[232;22H\x1b[1000;22H"
    )
    clean = _ANSI_RE.sub("", _ANSI_NEWLINE_RE.sub("\n", raw))
    assert clean == "LAF-5406Rzl2 Core-1# "
    profile = DRIVER.cli_profile
    assert profile.prompt_re.search("LAF-5406Rzl2 Core-1# ")
    assert profile.prompt_re.search("core-1(config)# ")
    assert profile.continue_re is not None and profile.continue_re.search(
        "Press any key to continue"
    )
    assert not profile.require_privileged


def test_interface_names() -> None:
    for ok in ("A1", "F8", "1/A1", "24", "1/24", "Trk1", "trk12"):
        assert DRIVER.validate_interface(ok) is None, ok
    assert DRIVER.validate_interface("A1;reload") is not None


def test_version() -> None:
    v = parse(
        caps.VERSION, [r("show system", "show_system.txt"), r("show modules", "show_modules.txt")]
    )
    assert v["hostname"] == "LAF-5406Rzl2 Core-1"
    assert v["model"] == "5406Rzl2" and v["product_number"] == "J9850A"
    assert v["software_version"] == "KB.16.01.0007"
    assert v["uptime"] == "384 days"


def test_interfaces_with_names_and_trunk_members() -> None:
    rows = parse(
        caps.INTERFACES,
        [r("show interfaces brief", "show_interfaces_brief.txt"), r("show name", "show_name.txt")],
    )
    by = {x["name"]: x for x in rows}
    assert len(rows) == 112
    assert by["A1"]["up"] and by["A1"]["speed_mbps"] == 1000 and by["A1"]["duplex"] == "full"
    assert by["E1"]["trunk"] == "Trk1" and by["E1"]["speed_mbps"] == 10000
    assert by["F8"]["description"] == "Link to LAF-5406Rzl2 Core-2"
    assert "description" not in by["A2"]


def test_all_interface_detail_counters_and_truncation() -> None:
    rows = parse(
        caps.INTERFACES_DETAIL,
        [
            r("show interfaces brief", "show_interfaces_brief.txt"),
            r("show name", "show_name.txt"),
            r("show interfaces", "show_interfaces.txt"),
        ],
    )
    by = {x["name"]: x for x in rows}
    assert by["A1"]["std_counters"]["out_discards"] == 1_946_338
    assert by["E1"]["std_counters"]["in_errors"] == 1
    # '2,527,...' is truncated by the switch: unknown, not 2527.
    assert "out_discards" not in by["F5"]["std_counters"]
    assert by["E1"]["media_type"] == "10G"


def test_single_interface_detail() -> None:
    d = parse(
        caps.INTERFACE_DETAIL,
        [r("show interfaces E1", "show_interfaces_E1.txt")],
        {"interface": "E1"},
    )
    assert d["up"] and d["description"] == "MLAG to LF-TR1-Rack2-SW1-Left"
    assert d["std_counters"]["in_crc"] == 1
    assert d["std_counters"]["in_discards"] == 4_940_072
    assert d["input_rate_bps"] == 61_008_000  # Kbps column converted


def test_vlans_with_port_membership() -> None:
    rows = parse(
        caps.VLANS,
        [
            r("show vlans", "show_vlans.txt"),
            r("show vlan ports all detail", "show_vlan_ports_all_detail.txt"),
        ],
    )
    by = {x["vlan_id"]: x for x in rows}
    assert len(rows) == 17 and by[2999]["name"] == "Guest Network"
    assert "A1" in by[1]["untagged"] and "A1" in by[20]["tagged"]
    assert by[12]["voice"] is True and by[14]["jumbo"] is True


def test_mac_table_normalized_and_filtered() -> None:
    res = [r("show mac-address", "show_mac_address.txt")]
    rows = parse(caps.MAC_TABLE, res)
    assert rows[0] == {"vlan": 1, "mac": "0003.2718.60cb", "port": "A21", "type": "dynamic"}
    only = parse(caps.MAC_TABLE, res, {"mac": "00-03-27-18-60-CB"})
    assert [x["port"] for x in only] == ["A21"]
    assert all(x["port"] == "D23" for x in parse(caps.MAC_TABLE, res, {"interface": "D23"}))


def test_arp() -> None:
    rows = parse(caps.ARP, [r("show arp", "show_arp.txt")])
    assert rows[0] == {
        "ip": "172.31.1.2",
        "mac": "6015.2ba6.2610",
        "type": "dynamic",
        "interface": "F8",
    }


def test_lldp_detail_with_management_address() -> None:
    rows = parse(caps.LLDP_NEIGHBORS, [r("show lldp info remote-device all", "show_lldp_all.txt")])
    assert len(rows) == 14
    e1 = next(x for x in rows if x["local_port"] == "E1")
    assert e1["system_name"] == "LF-TR1-Rack2-SW1-Left"
    assert e1["port_id"] == "eth-0-24"
    assert e1["management_address"] == "172.31.1.42"
    assert e1["chassis_id"] == "649d.9933.f5d4"


def test_transceivers_ddm() -> None:
    rows = parse(caps.TRANSCEIVERS, [r("x", "show_transceiver_detail.txt")])
    by = {x["interface"]: x for x in rows}
    assert len(rows) == 8
    assert by["D24"]["ddm"]["rx_power_dbm"] == -14.294
    assert by["A21"]["ddm"]["temperature_c"] == 44.14
    assert "ddm" not in by["A23"]  # no DOM support


def test_environment_flags_failed_management_module() -> None:
    env = parse(
        caps.ENVIRONMENT,
        [
            r("show system fans", "show_system_fans.txt"),
            r("show system power-supply", "show_system_power_supply.txt"),
            r("show system temperature", "show_system_temperature.txt"),
            r("show modules", "show_modules.txt"),
        ],
    )
    assert env["healthy"] is False
    assert env["alerts"] == ["module MM1 (HP J9827A Management Module 5400Rzl2): Failed"]
    assert len(env["fans"]) == 6 and len(env["power_supplies"]) == 2
    assert "temperature" not in env  # all-zero sensor row = not reported
    slots = {m["slot"]: m for m in env["modules"]}
    assert slots["A"]["status"] == "Up" and slots["A"]["serial"].startswith("SG")


def test_port_channels_lacp() -> None:
    rows = parse(
        caps.PORT_CHANNELS,
        [
            r("show trunks", "show_trunks.txt"),
            r("show lacp", "show_lacp.txt"),
            r("show interfaces brief", "show_interfaces_brief.txt"),
        ],
    )
    assert rows == [
        {
            "name": "Trk1",
            "mode": "LACP",
            "protocol": "lacp",
            "members": [
                {
                    "port": "E1",
                    "bundled": True,
                    "lacp_status": "Success",
                    "partner": True,
                    "description": "MLAG to LF-TR1-Rack2-SW1-Left",
                },
                {
                    "port": "F1",
                    "bundled": True,
                    "lacp_status": "Success",
                    "partner": True,
                    "description": "MLAG to LF-TR1-Rack2-SW1-Right",
                },
            ],
            "bundled_count": 2,
            "up": True,
        }
    ]


def test_ip_interfaces_and_routes() -> None:
    ifs = parse(caps.IP_INTERFACES, [r("show ip", "show_ip.txt")])
    assert ifs[0] == {
        "name": "DEFAULT_VLAN",
        "config": "Manual",
        "ip_address": "172.31.1.200/16",
        "status": "up",
    }
    assert {"name": "OT Network", "config": "Disabled", "status": "disabled"} in ifs
    routes = parse(caps.ROUTES, [r("show ip route", "show_ip_route.txt")])
    by = {x["prefix"]: x for x in routes}
    assert by["0.0.0.0/0"]["next_hops"] == [{"via": "172.31.1.2", "distance": 1, "metric": 1}]
    assert by["10.16.2.0/24"]["code"] == "bgp" and by["10.16.2.0/24"]["sub_type"] == "external"
    assert by["172.31.0.0/16"]["connected"] == "DEFAULT_VLAN"
    assert by["127.0.0.0/8"]["reject"] is True


def test_logs_normalized_for_severity_summary() -> None:
    text = parse(caps.LOGS, [r("show logging -r", "show_logging_today.txt")], {"lines": 200})
    lines = text.splitlines()
    assert lines[0] < lines[-1]  # chronological
    assert any("auth-warning: AM2: Invalid user name/password" in ln for ln in lines)
    summary = an.summarize_logs(text)
    assert summary["by_severity"]["warning"] >= 1
    newest_problem = next(ln for ln in reversed(lines) if "-warning:" in ln)
    assert summary["recent_problems"][-1] == newest_problem


def test_build_logs_filters_two_days() -> None:
    cmds = build_logs({})
    assert len(cmds) == 2 and all(c.startswith("show logging -r ") for c in cmds)


def test_ntp_status_key_value() -> None:
    state = an.ntp_state((FIX / "show_ntp_status.txt").read_text(encoding="utf-8"))
    assert state == {"synced": True, "peer": "172.31.20.12", "stratum": 4, "offset_s": -7.6091}


@pytest.mark.parametrize(
    "line",
    [
        'snmp-server community "public" operator',
        'radius-server host 10.0.0.5 key "s3cret"',
        "password manager user-name admin sha1 0123abcd",
    ],
)
def test_running_config_redacts_secrets(line: str) -> None:
    text = parse(caps.RUNNING_CONFIG, [CommandResult(command="show running-config", output=line)])
    assert "<redacted>" in text
    assert "public" not in text and "s3cret" not in text and "0123abcd" not in text


def test_remote_port_uses_description_for_locally_assigned_ids() -> None:
    from switch_mcp.tools.diagnostics import _remote_port

    assert _remote_port({"port_id": "129", "port_description": "E1"}) == "E1"
    assert _remote_port({"port_id": "eth-0-24", "port_description": "Uplink to X"}) == "eth-0-24"
    assert _remote_port({"port_id": "168", "port_description": "Link to Core 2"}) == "168"


def test_speed_issue_message_without_speed_text() -> None:
    issues = an.assess_port(
        {"name": "B18", "up": True, "speed_mbps": 100, "media_type": "1000BASE"}
    )
    assert any(i["detail"] == "negotiated 100 Mb/s on a 1G-capable port" for i in issues)
