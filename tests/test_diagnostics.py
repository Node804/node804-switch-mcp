"""Composite diagnostics: pure analysis + multi-switch tools over fake transports."""

from __future__ import annotations

from typing import Any

import pytest

from switch_mcp import analysis as an
from switch_mcp.config.switches import SwitchEntry
from switch_mcp.drivers import fsos
from switch_mcp.drivers.fsos import FsosDriver
from switch_mcp.session import SwitchSession
from switch_mcp.tools import _common, diagnostics
from switch_mcp.transports import CommandResult, Transport

# --- analysis -----------------------------------------------------------------


def test_normalize_mac_formats() -> None:
    for s in ("a8:52:d4:c2:e2:80", "A8-52-D4-C2-E2-80", "a852.d4c2.e280", "a852d4c2e280"):
        assert an.normalize_mac(s) == "a852.d4c2.e280"
    assert an.normalize_mac("a8:52") is None


def test_counter_history_deltas_and_reset() -> None:
    h = an.CounterHistory()
    assert h.record("sw", "p", {"in_crc": 5}, now=0) is None
    deltas, secs = h.record("sw", "p", {"in_crc": 9}, now=60) or ({}, 0)
    assert deltas == {"in_crc": 4} and secs == 60
    assert h.record("sw", "p", {"in_crc": 1}, now=120) is None  # cleared counters


def _detail(**kw: Any) -> dict[str, Any]:
    base = {"name": "eth-0-1", "up": True, "std_counters": {"in_packets": 1_000_000}}
    base.update(kw)
    return base


def test_assess_growing_crc_is_warning_historic_is_info() -> None:
    d = _detail(std_counters={"in_packets": 1_000_000, "in_crc": 50})
    growing = an.assess_port(d, deltas=({"in_crc": 7}, 300.0))
    assert growing[0]["severity"] == "warning" and "+7" in growing[0]["detail"]
    historic = an.assess_port(d, deltas=({"in_crc": 0}, 300.0))
    assert historic[0]["severity"] == "info" and historic[0]["growth"] == "stable"


def test_assess_speed_duplex_flap_optic_description() -> None:
    d = _detail(
        speed="1000Mb/s",
        speed_mbps=1000,
        media_type="10GBASE_T",
        duplex="Half",
        system_time="2026-11-23 16:00:00",
        last_down="2026-11-23 12:00:00",
        description="to printer",
    )
    issues = an.assess_port(
        d,
        lldp={"system_name": "CORE-SW"},
        optic={"alarms": ["rx_power_dbm:low_alarm"]},
    )
    checks = {i["check"]: i["severity"] for i in issues}
    assert checks == {
        "optic": "critical",
        "duplex": "warning",
        "flap": "warning",
        "speed": "info",
        "description": "info",
    }
    assert issues[0]["check"] == "optic"  # worst first


def test_logs_and_ntp() -> None:
    logs = an.summarize_logs(
        "Nov 23 sw IMISH-warning: x\nNov 23 sw ntpdc-err: y\nNov 23 sw sshd-info: z\n"
    )
    assert logs["by_severity"] == {"warning": 1, "err": 1, "info": 1}
    assert len(logs["recent_problems"]) == 2
    ntp = an.ntp_state("     remote  refid st\n====\n*10.0.0.5   1.2.3.4   3  60 1024  377\n")
    assert ntp == {"synced": True, "peer": "10.0.0.5", "stratum": 3}
    assert an.ntp_state(" 10.0.0.5 .INIT. 16 - 64 0\n")["synced"] is False


def test_parse_all_interface_detail_real_format() -> None:
    text = """\
Interface eth-0-14
  Interface current state: DOWN
  Speed - 1000Mb/s , Duplex - Auto  , Media type is 10GBASE_T
  Last up time(UTC): 2026-11-16 19:33:39
  Last down time(UTC): 2026-11-16 19:33:42
  Current system time(UTC): 2026-11-23 16:15:24
    100 packets input, 6400 bytes
    0 runts, 0 giants, 0 input errors, 0 CRC
    616944000 packets output, 1 bytes
    0 underruns, 0 output errors, 0 pause output
    8404002 output discard
Interface eth-0-20
  Interface current state: UP
  Speed - 10Gb/s , Duplex - Full  , Media type is 10GBASE_T
  Last up time(UTC): 2026-08-16 05:17:51
  Last down time: -
Interface vlan1
  Interface current state: UP
"""
    rows = fsos.parse_all_interface_detail([CommandResult(command="x", output=text)], {})
    by = {r["name"]: r for r in rows}
    assert by["eth-0-14"]["up"] is False
    assert by["eth-0-14"]["std_counters"]["out_discards"] == 8404002
    assert by["eth-0-14"]["last_down"] == "2026-11-16 19:33:42"
    assert by["eth-0-20"]["speed_mbps"] == 10000 and "last_down" not in by["eth-0-20"]
    assert by["vlan1"]["up"] is True


# --- fleet tools over fake switches --------------------------------------------------

MAC_HDR = (
    "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n"
)
ARP_HDR = " Protocol    Address          Age (min)  Hardware Addr   Interface   Type\n"


def lldp(local: str, name: str, mgmt: str, port: str = "eth-0-1") -> str:
    return (
        f"Remote LLDP Information of port {local}\n=====\nNeighbor Index : 1\n"
        f"Chassis ID : 00:11:22:33:44:55\nPort ID : {port}\nSystem Name : {name}\n"
        f"Management Address : {mgmt}\n"
    )


SWITCHES: dict[str, dict[str, str]] = {
    "core": {
        "show version": "FSOS Software, S5850C, Version 3.3\nCORE uptime is 1 days\n",
        "show ip arp": ARP_HDR + " Internet    10.0.0.50     1   aaaa.bbbb.cccc  vlan10  D\n",
        "show mac address-table": MAC_HDR + "10      aaaa.bbbb.cccc    dynamic     eth-0-24\n",
        "show lldp neighbor": lldp("eth-0-24", "IDF", "10.0.0.2"),
        "show channel-group summary": "Aggregator Name  Mode  Protocol  Ports\n-----",
        "show interface status": "Port  Status  Duplex  Speed  Mode  Type  Description\n",
        "show management ip address": "Management IP address is: 10.0.0.1/24\n",
        "show ip interface brief": "Interface IP-Address Status Protocol\n",
    },
    "idf": {
        "show version": "FSOS Software, S5850C, Version 3.3\nIDF uptime is 1 days\n",
        "show ip arp": ARP_HDR,
        "show mac address-table": MAC_HDR + "10      aaaa.bbbb.cccc    dynamic     eth-0-7\n",
        "show lldp neighbor": lldp("eth-0-1", "CORE", "10.0.0.1", port="eth-0-24"),
        "show channel-group summary": "Aggregator Name  Mode  Protocol  Ports\n-----",
        "show interface status": (
            "Port       Status  Duplex  Speed   Mode    Type          Description\n"
            "eth-0-7    up      a-full  a-1000  access  1000BASE_T    desk 12\n"
        ),
        "show management ip address": "Management IP address is: 10.0.0.2/24\n",
        "show ip interface brief": "Interface IP-Address Status Protocol\n",
    },
}


class Fake(Transport):
    name = "fake"

    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs

    def run(self, commands: list[str], *, fmt: str = "text") -> list[CommandResult]:  # type: ignore[override]
        return [CommandResult(command=c, output=self.outputs.get(c, "")) for c in commands]


@pytest.fixture
def fleet(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    sessions = {
        n: SwitchSession(
            SwitchEntry(name=n, host=f"10.0.0.{i + 1}", username="u", password="p"),
            FsosDriver(),
            Fake(out),
        )
        for i, (n, out) in enumerate(SWITCHES.items())
    }
    monkeypatch.setattr(_common.ToolContext, "session", lambda self, n: sessions[n])
    monkeypatch.setattr(diagnostics, "_configured_names", lambda: list(sessions))

    class Gate:
        def tool(self, mcp: Any, **_: Any) -> Any:
            def deco(fn: Any) -> Any:
                tools[fn.__name__] = fn
                return fn

            return deco

    tools: dict[str, Any] = {}
    ctx = _common.ToolContext(mcp=None, gate=Gate(), tls=None)  # type: ignore[arg-type]
    diagnostics.register_diagnostic_tools(ctx)
    return tools


async def test_find_host_follows_uplink_to_edge(fleet: dict[str, Any]) -> None:
    out = await fleet["find_host"]("10.0.0.50")
    host = out["hosts"][0]
    assert host["mac"] == "aaaa.bbbb.cccc"
    assert host["edge"]["switch"] == "idf" and host["edge"]["port"] == "eth-0-7"
    assert host["edge"]["description"] == "desk 12"
    core = next(loc for loc in host["locations"] if loc["switch"] == "core")
    assert core["uplink"] is True and core["neighbor_managed"] is True


async def test_find_host_by_mac_fragment_and_miss(fleet: dict[str, Any]) -> None:
    out = await fleet["find_host"]("bbbb.cc")
    assert out["hosts"][0]["mac"] == "aaaa.bbbb.cccc"
    miss = await fleet["find_host"]("10.9.9.9")
    assert miss["found"] is False


async def test_topology_dedupes_bidirectional_link(fleet: dict[str, Any]) -> None:
    out = await fleet["get_topology"]()
    assert len(out["switch_links"]) == 1
    link = out["switch_links"][0]
    assert {link["a"], link["b"]} == {"core", "idf"} and "one_sided" not in link
    assert out["unmanaged_network_devices"] == []


async def test_fleet_summary(fleet: dict[str, Any]) -> None:
    out = await fleet["get_fleet_summary"]()
    assert out["switches"] == 2 and out["reachable"] == 2
    assert out["firmware"] == {"S5850C 3.3": ["core", "idf"]}


def test_giants_on_jumbo_port_without_errors_are_suppressed() -> None:
    d = _detail(
        max_frame_size="9600", std_counters={"in_packets": 100, "in_giants": 70, "in_errors": 0}
    )
    assert an.assess_port(d, deltas=({"in_giants": 30}, 48.0)) == []
    d2 = _detail(
        max_frame_size="1534", std_counters={"in_packets": 100, "in_giants": 70, "in_errors": 70}
    )
    growing = an.assess_port(d2, deltas=({"in_giants": 5, "in_errors": 5}, 30.0))
    assert {i["check"] for i in growing} == {"in_giants", "in_errors"}
    assert all(i["severity"] == "warning" and i["growth"] == "increasing" for i in growing)


def test_first_sample_lifetime_counters_are_info_with_recheck() -> None:
    d = _detail(std_counters={"out_packets": 100, "out_discards": 7})
    (issue,) = an.assess_port(d)
    assert issue["severity"] == "info" and issue["growth"] == "unknown"
    assert issue["recheck"] == "true"
    (stable,) = an.assess_port(d, deltas=({"out_discards": 0}, 75.0))
    assert stable["growth"] == "stable" and "recheck" not in stable


def test_numeric_syslog_levels_fsos_3_0() -> None:
    out = an.summarize_logs("Nov 23 sw IMISH-6: ready\nNov 23 sw chsm-3: PSU fail\n")
    assert out["by_severity"] == {"info": 1, "err": 1}


def test_temperature_headroom_uses_each_sensors_own_limit() -> None:
    env = {
        "sensor_status": [
            {"temperature": "64", "upper_alarm": "70", "position": "AROUND_CHIP"},
            {"temperature": "77", "upper_alarm": "100", "position": "SWITCH_CHIP"},
        ]
    }
    head = an.temperature_headroom(env)
    assert head == {
        "sensor": "AROUND_CHIP",
        "temperature_c": 64.0,
        "alarm_c": 70.0,
        "margin_c": 6.0,
    }


async def test_fleet_summary_flags_name_mismatch(fleet: dict[str, Any]) -> None:
    out = await fleet["get_fleet_summary"]()
    assert out["hostname_mismatches"] == []  # 'core'/'CORE', 'idf'/'IDF' match


def test_self_caused_ntp_log_noise_ignored() -> None:
    text = "Nov 23 sw ntpdc-err: ***getresponse res=0\nNov 23 sw IMISH-err: real\n"
    out = an.summarize_logs(text, ignore=FsosDriver.self_noise_log_re)
    assert out["by_severity"] == {"err": 1} and out["ignored_self_caused"] == 1


def test_match_switch_prefers_ip_over_wrong_hostname() -> None:
    idx = {"10.0.0.43": "Rack2-SW1-Right", "name:" + an.norm_name("Rack2-SW1-Right"): "wrong"}
    n = {"system_name": "Rack2-SW1-Right", "management_address": "10.0.0.99"}
    assert diagnostics._match_switch(n, idx) is None  # IP known and unmanaged: no name guess
    assert diagnostics._match_switch({"management_address": "10.0.0.43"}, idx) == "Rack2-SW1-Right"


async def test_find_host_falls_back_to_lldp_neighbor(fleet: dict[str, Any]) -> None:
    out = await fleet["find_host"]("00:11:22:33:44:55")
    host = out["hosts"][0]
    assert host["locations"] == [] and "LLDP neighbor" in host["answer"]
    assert "core port eth-0-24" in host["lldp_on"]
