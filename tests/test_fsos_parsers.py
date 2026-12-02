"""FSOS parser tests. Fixtures follow the output examples in the FS S5850C/S5460C
configuration guide (spacing normalised to the fixed-width CLI layout)."""

from __future__ import annotations

from switch_mcp.drivers import fsos
from switch_mcp.transports.base import CommandResult


def r(text: str, cmd: str = "x") -> list[CommandResult]:
    return [CommandResult(command=cmd, output=text)]


VERSION = """\
FS Software, S5850C-12XMS2C, Version 7.4.1.r1
Copyright (C) 2009-2023 FS.COM INC.. All rights reserved.
The current running image is flash:/boot/S5850C-v7.4.1.r1.bin
 CORE-A uptime is 12 days, 3 hours, 4 minutes
 Hardware Type          :  S5850C-12XMS2C
 Hardware Version       :  1.0
 SDRAM size             :  4096M
 Flash size             :  8192M
 EPLD Version           :  1
 BootRom Version        :  3.0.2
 System serial number   :  CG2309123456
"""


def test_version() -> None:
    v = fsos.parse_version(r(VERSION))
    assert v["model"] == "S5850C-12XMS2C"
    assert v["software_version"] == "7.4.1.r1"
    assert v["hostname"] == "CORE-A"
    assert v["uptime"].startswith("12 days")
    assert v["serial"] == "CG2309123456"
    assert v["bootrom_version"] == "3.0.2"
    assert v["running_image"].endswith(".bin")


INTERFACES = """\
Port       Status      Duplex  Speed   Mode    Type          Description
------------------------------------------------------------------------------
eth-0-1    up          a-full  a-1000  access  1000BASE_T    uplink to fw
eth-0-2    admin down  auto    auto    access  1000BASE_T
eth-0-13   down        auto    auto    trunk   10GBASE_SR
"""


def test_interfaces_fixed_width_with_multiword_status() -> None:
    rows = fsos.parse_interfaces(r(INTERFACES), {})
    assert [x["name"] for x in rows] == ["eth-0-1", "eth-0-2", "eth-0-13"]
    assert rows[0]["status"] == "up" and rows[0]["up"] is True
    assert rows[0]["description"] == "uplink to fw"
    assert rows[1]["status"] == "admin down"
    assert rows[2]["mode"] == "trunk"


VLANS = """\
VLAN ID Name             State   STP ID  Member ports
                                         (u)-Untagged, (t)-Tagged
======= ================ ======= ======= ========================
1       default          ACTIVE  0       eth-0-2(u) eth-0-3(u)
                                         eth-0-4(u) eth-0-5(t)
2       VLAN0002         ACTIVE  0       eth-0-1(u)
"""


def test_vlans_with_continuation_lines() -> None:
    rows = fsos.parse_vlans(r(VLANS), {})
    assert len(rows) == 2
    assert rows[0]["vlan_id"] == 1
    assert rows[0]["untagged"] == ["eth-0-2", "eth-0-3", "eth-0-4"]
    assert rows[0]["tagged"] == ["eth-0-5"]
    assert rows[1]["name"] == "VLAN0002"


MAC = """\
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
1       0000.1234.5678    static      eth-0-1
10      7c5a.1c0b.a2b0    dynamic     agg1
"""


def test_mac_table_and_builder() -> None:
    rows = fsos.parse_mac_table(r(MAC), {})
    assert rows == [
        {"vlan": 1, "mac": "0000.1234.5678", "type": "static", "port": "eth-0-1"},
        {"vlan": 10, "mac": "7c5a.1c0b.a2b0", "type": "dynamic", "port": "agg1"},
    ]
    assert fsos.build_mac_table({"vlan": 10}) == ["show mac address-table vlan 10"]
    assert fsos.build_mac_table({"interface": "eth-0-1", "vlan": 3}) == [
        "show mac address-table interface eth-0-1"
    ]


LLDP = """\
Local Port eth-0-1 has 0 neighbor(s)

Local Port eth-0-9 has 1 neighbor(s)

Remote LLDP Information of port eth-0-9
============================================================
Neighbor Index : 1
Chassis ID type: Mac address
Chassis ID : 48:16:be:a4:d7:09
Port ID type : Interface Name
Port ID : eth-0-9
TTL : 160
System Name : IDF-2
Management Address : 10.0.0.22
"""


def test_lldp() -> None:
    rows = fsos.parse_lldp(r(LLDP), {})
    assert len(rows) == 1
    assert rows[0]["local_port"] == "eth-0-9"
    assert rows[0]["chassis_id"] == "48:16:be:a4:d7:09"
    assert rows[0]["system_name"] == "IDF-2"
    assert rows[0]["management_address"] == "10.0.0.22"


XCVR = """\
Port eth-1-2 transceiver info:
Transceiver Type: 10G Base-SR
Transceiver Vendor Name : OEM
Transceiver PN : SFP-10GB-SR
Transceiver S/N : 201033PST1077C
Transceiver Output Wavelength: 850 nm
----------------------------------------------------------------------------
                    High Alarm  High Warn   Low Warn    Low Alarm
          Temperature Threshold Threshold Threshold Threshold
Port      (Celsius)  (Celsius)  (Celsius)  (Celsius)  (Celsius)
--------- ---------- ---------- ---------- ---------- ----------
eth-1-2   25.92      95.00      90.00      -20.00     -25.00
         Optical     High Alarm High Warn  Low Warn   Low Alarm
        Receive Power Threshold Threshold Threshold Threshold
Port      (dBm)      (dBm)      (dBm)      (dBm)      (dBm)
--------- ---------- ---------- ---------- ---------- ----------
eth-1-2   -12 -      1.00       0.00       -19.00     -20.00
"""


def test_transceivers_with_alarm_flag() -> None:
    rows = fsos.parse_transceivers(r(XCVR), {})
    assert len(rows) == 1
    x = rows[0]
    assert x["interface"] == "eth-1-2"
    assert x["vendor"] == "OEM" and x["part_number"] == "SFP-10GB-SR"
    assert x["ddm"]["temperature_c"] == 25.92
    assert x["ddm"]["rx_power_dbm"] == -12
    assert x["alarms"] == ["rx_power_dbm:low_warning"]
    assert x["thresholds"]["temperature_c"]["high_alarm"] == 95.0
    assert fsos.parse_transceivers(r(XCVR), {"interface": "eth-0-1"}) == []


ENV = """\
Fan tray status:
Index  Status
1      PRESENT
Power status:
Index  Status   Power  Type  Alert
1      PRESENT  OK     AC    NO
2      PRESENT  FAIL   AC    YES
---------------------------------------------------------
Sensor status (Degree Centigrade):
Index Temperature Lower_alarm Upper_alarm Critical_limit
1     50          5           70          90
"""


def test_environment_flags_failed_psu() -> None:
    env = fsos.parse_environment(r(ENV), {})
    assert env["healthy"] is False
    assert any("power_status[2]" in a for a in env["alerts"])
    assert env["sensor_status"][0]["temperature"] == "50"
    assert len(env["power_status"]) == 2


AGG = """\
Aggregator Name Mode      Protocol       Ports
----------------+---------+--------------+------------------------------
agg1(SU)        SLB       LACP(Dynamic)  eth-0-1(B) eth-0-2(B) eth-0-3(s)
                                         eth-0-4(B)
"""


def test_port_channels() -> None:
    rows = fsos.parse_port_channels(r(AGG), {})
    assert rows[0]["name"] == "agg1"
    assert rows[0]["up"] is True
    assert rows[0]["protocol"] == "LACP(Dynamic)"
    assert len(rows[0]["members"]) == 4
    assert rows[0]["bundled_count"] == 3


def test_arp_ip_brief_routes() -> None:
    arp = fsos.parse_arp(
        r(
            "Protocol Address Age (min) Hardware Addr Interface\n"
            "Internet 10.10.0.1        - 8e79.b120.2e00 vlan4094\n"
            "Internet 10.10.0.2        0 1a53.71e9.c000 vlan10\n"
        ),
        {},
    )
    assert [a["ip"] for a in arp] == ["10.10.0.1", "10.10.0.2"]
    assert arp[1]["interface"] == "vlan10"

    ipb = fsos.parse_ip_interfaces(
        r(
            "Interface  IP-Address  Status       Protocol\n"
            "eth-0-1    1.1.1.1     up           up\n"
            "vlan10     10.1.0.1    admin down   down\n"
        ),
        {},
    )
    assert ipb[0]["name"] == "eth-0-1"
    assert ipb[1]["status"] == "admin down"

    routes = fsos.parse_routes(
        r(
            "Codes: K - kernel, C - connected, S - static\n\n"
            "S        0.0.0.0/0 [1/0] via 10.10.38.1, eth-0-1\n"
            "C        10.10.38.0/24 is directly connected, eth-0-1\n"
            "O        10.20.0.0/16 [110/2] via 1.1.1.2, eth-0-2\n"
            "                      [110/2] via 1.1.1.6, eth-0-3\n"
        ),
        {},
    )
    assert [x["prefix"] for x in routes] == ["0.0.0.0/0", "10.10.38.0/24", "10.20.0.0/16"]
    assert routes[0]["next_hops"] == [
        {"via": "10.10.38.1", "interface": "eth-0-1", "distance": 1, "metric": 0}
    ]
    assert routes[1]["connected"] == "eth-0-1"
    assert len(routes[2]["next_hops"]) == 2


def test_interface_detail_counters() -> None:
    text = """\
Interface eth-0-1
  Interface current state: UP
  Hardware is Ethernet, address is 7c5a.1c0b.a2b0 (bia 7c5a.1c0b.a2b0)
  Speed - 1000Mb/s , Duplex - Full , Media type is 1000BASE_T
  The Maximum Frame Size is 1534 bytes
  5 minute input rate 1200 bits/sec, 2 packets/sec
    10 packets input, 640 bytes
    0 runts, 0 giants, 3 input errors, 2 CRC
    20 packets output, 1280 bytes
"""
    d = fsos.parse_interface_detail(r(text), {"interface": "eth-0-1"})
    assert d["state"] == "UP"
    assert d["mac"] == "7c5a.1c0b.a2b0"
    assert d["max_frame_size"] == "1534"
    assert d["counters"]["in_input_errors"] == 3
    assert d["counters"]["in_crc"] == 2
    assert d["counters"]["out_packets_output"] == 20


# --- Formats captured from a live S5850C-12XMS2C on FSOS 3.3.1.2.2 (values anonymised) ---

VERSION_V3 = """\
FSOS Software, S5850C, Version 3.3.1.2.2
Copyright (C) FS.COM. (enterprise-id 52642,1)  All Rights Reserved.
The current running image is flash:/boot/S5850C_Series_Switches_FSOS--v3.3.1.2.2.s.bin

SW-LAB uptime is 105 days, 1 hours, 13 minutes
Hardware Type is 12XMS2C
Hardware Version is 1.0
SDRAM size 2048M
Flash size 8192M
BootRom Version is v1.1.3
System serial number is CG0000000000N00000
Current Web Version is 3.3.1.2.2
"""


def test_version_fsos3_is_format() -> None:
    v = fsos.parse_version(r(VERSION_V3))
    assert v["model"] == "S5850C-12XMS2C"
    assert v["software_version"] == "3.3.1.2.2"
    assert v["serial"] == "CG0000000000N00000"
    assert v["hardware_version"] == "1.0"
    assert v["bootrom_version"] == "v1.1.3"
    assert v["hostname"] == "SW-LAB"


ENV_V3 = """\
Fan Module:
------------------------------------------
FanId   Index   Status  Speed       Mode
1       1-1     OK       40%        Auto
2       1-2     OK       40%        Auto
Power status:
Index     Status    Power     Type      Alert
1         PRESENT   OK        AC        NO
---------------------------------------------------------
Sensor status (Degree Centigrade):
Index Temperature Lower_alarm Upper_alarm Critical_limit Position
1     54.31       5           70          85             AROUND_CHIP
3     59.00       -10         100         110            SWITCH_CHIP
"""


def test_environment_fsos3_fan_module() -> None:
    env = fsos.parse_environment(r(ENV_V3), {})
    assert env["healthy"] is True
    assert [f["status"] for f in env["fan_module"]] == ["OK", "OK"]
    assert env["sensor_status"][1]["position"] == "SWITCH_CHIP"


def test_arp_type_column_and_local_route() -> None:
    arp = fsos.parse_arp(
        r(
            " Protocol    Address          Age (min)  Hardware Addr   Interface   Type\n"
            " Internet    10.0.0.1               15   0000.5e00.0101  vlan1       D\n"
        ),
        {},
    )
    assert arp[0]["type"] == "D"
    routes = fsos.parse_routes(r("C        10.0.0.44/32 is in local loopback, vlan1\n"), {})
    assert routes[0]["local"] == "vlan1"


def test_mac_table_mlag_flags_fsos_3_0() -> None:
    text = (
        MAC
        + "1       00c0.fffd.e398    dynamic     agg1(MI)\n1       00c0.fffd.e2d7    dynamic     eth-0-25(MO)\n"
    )
    rows = fsos.parse_mac_table(r(text), {})
    assert rows[2] == {
        "vlan": 1,
        "mac": "00c0.fffd.e398",
        "type": "dynamic",
        "port": "agg1",
        "flags": "MI",
    }
    assert rows[3]["port"] == "eth-0-25" and rows[3]["flags"] == "MO"
    assert "flags" not in rows[0]
