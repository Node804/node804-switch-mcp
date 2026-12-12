"""ntc-templates layer: Netmiko-only OSes get structured tools.

Fixtures under tests/fixtures/ntc/<ntc platform>/<command>.txt are sample output in
the layout each community template parses; the tests pin our mapping onto the
shapes the composite tools (health, find_host, topology, problem ports) expect.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from switch_mcp.config.switches import SwitchEntry
from switch_mcp.config_redact import MASK, redact_config
from switch_mcp.drivers import get_driver, ntc
from switch_mcp.session import SwitchSession
from switch_mcp.tools import _common
from switch_mcp.transports import CommandResult, Transport

FIXTURES = Path(__file__).parent / "fixtures" / "ntc"


def parse(device_type: str, capability: str, args: dict[str, Any] | None = None) -> Any:
    """Run one capability's parser over its fixture."""
    nt = ntc.ntc_platform(device_type)
    assert nt
    spec = next(s for s in ntc.SPECS[nt] if s.capability == capability)
    cmd = spec.command or spec.build({"interface": "X"})[0].rsplit(" ", 1)[0]
    text = (FIXTURES / nt / (cmd.lstrip("/").replace(" ", "_") + ".txt")).read_text("utf-8")
    cap = get_driver(f"netmiko:{device_type}").capability(capability)
    assert cap is not None and cap.parse is not None
    return cap.parse([CommandResult(command=cmd, output=text)], args or {})


def by(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {r[key]: r for r in rows}


# --- the table itself -------------------------------------------------------------


def test_every_spec_template_exists_and_has_the_fields_we_read() -> None:
    """Catches ntc-templates renaming a template or a Value under us."""
    for platform, specs in ntc.SPECS.items():
        assert platform in ntc.FAMILIES
        for spec in specs:
            assert ntc.template_exists(spec.template), spec.template
            values = set(ntc.template_values(spec.template))
            missing = set(spec.keys) - values
            assert not missing, f"{spec.template}: {sorted(missing)} not in {sorted(values)}"


def test_every_netmiko_alias_is_a_real_device_type() -> None:
    from switch_mcp.drivers.netmiko_generic import netmiko_device_types

    known = netmiko_device_types()
    assert set(ntc.NETMIKO_TO_NTC) <= known
    assert set(ntc.NETMIKO_TO_NTC.values()) <= set(ntc.FAMILIES)


@pytest.mark.parametrize(
    ("device_type", "verb", "expected"),
    [
        ("cisco_ios", "show", {"interfaces", "lldp_neighbors", "mac_table", "arp", "routes"}),
        ("cisco_nxos", "show", {"environment", "port_channels"}),
        ("arista_eos", "show", {"transceivers", "port_channels"}),
        ("juniper_junos", "show", {"lldp_neighbors", "mac_table", "port_channels"}),
        ("hp_comware", "display", {"interfaces", "lldp_neighbors", "mac_table"}),
        ("huawei", "display", {"interfaces_detail", "mac_table", "port_channels"}),
        ("fortinet", "get", {"interfaces", "arp", "routes", "ip_interfaces"}),
        ("mikrotik_routeros", "/", {"interfaces", "lldp_neighbors", "mac_table", "routes"}),
        ("paloalto_panos", "show", {"lldp_neighbors", "mac_table", "port_channels"}),
        ("ubiquiti_edgeswitch", "show", {"vlans", "arp"}),
        ("ubiquiti_unifiswitch", "show", {"vlans", "arp"}),
        ("ubiquiti_edgerouter", "show", {"interfaces", "arp", "routes"}),
    ],
)
def test_capabilities_per_os(device_type: str, verb: str, expected: set[str]) -> None:
    drv = get_driver(f"netmiko:{device_type}")
    assert drv.read_verbs == (verb,)
    assert expected | {"version"} <= set(drv.capabilities())


def test_unsafe_text_capabilities_are_not_offered() -> None:
    # FortiOS config holds private keys; PAN-OS config and logs belong to the PAN-OS MCP.
    assert "running_config" not in get_driver("netmiko:fortinet").capabilities()
    pan = get_driver("netmiko:paloalto_panos").capabilities()
    assert "running_config" not in pan and "logs" not in pan


# --- interface names ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("platform", "short", "long"),
    [
        ("cisco_ios", "Gi1/0/1", "GigabitEthernet1/0/1"),
        ("cisco_ios", "Po1", "Port-channel1"),
        ("cisco_nxos", "Eth1/49", "Ethernet1/49"),
        ("cisco_nxos", "Po10", "port-channel10"),
        ("arista_eos", "Et49", "Ethernet49"),
        ("hp_comware", "XGE1/0/49", "Ten-GigabitEthernet1/0/49"),
        ("hp_comware", "BAGG1", "Bridge-Aggregation1"),
        ("huawei_vrp", "GE0/0/1", "GigabitEthernet0/0/1"),
        ("juniper_junos", "ge-0/0/0.0", "ge-0/0/0"),
        ("mikrotik_routeros", "ether1", "ether1"),
    ],
)
def test_interface_names_are_canonical(platform: str, short: str, long: str) -> None:
    fam = ntc.FAMILIES[platform]
    assert ntc.canon_if(short, fam) == long
    assert ntc.canon_if(long, fam) == long


# --- Cisco IOS ----------------------------------------------------------------------


def test_ios_interfaces_status_and_speed() -> None:
    rows = by(parse("cisco_ios", "interfaces"), "name")
    up = next(r for r in rows.values() if r["status"] == "up")
    assert up["up"] and up["enabled"]
    assert any(r["status"] == "admin down" and not r["enabled"] for r in rows.values())
    assert any(r["status"] == "down" for r in rows.values())
    # Long names, so they join with interface detail / LLDP / MAC tables.
    assert all(
        n.startswith(("GigabitEthernet", "TenGigabitEthernet", "Port-channel")) for n in rows
    )


def test_ios_phone_is_not_an_uplink_neighbor() -> None:
    from switch_mcp.tools.diagnostics import _is_netdev

    rows = parse("cisco_ios", "lldp_neighbors")
    assert rows and all(r["local_port"] for r in rows)
    phones = [r for r in rows if "Telephone" in r.get("system_capabilities", "")]
    assert phones and not any(_is_netdev(r) for r in phones)


def test_ios_mac_arp_routes_port_channels() -> None:
    macs = parse("cisco_ios", "mac_table")
    assert macs and all("." in m["mac"] and isinstance(m["vlan"], int) for m in macs)
    assert not any(m["port"].lower().startswith("cpu") for m in macs)
    arp = parse("cisco_ios", "arp")
    assert arp and all({"ip", "mac"} <= set(a) for a in arp)
    routes = by(parse("cisco_ios", "routes"), "prefix")
    assert any(r.get("connected") for r in routes.values())
    assert any(len(r["next_hops"]) > 1 for r in routes.values())  # ECMP grouped
    lags = parse("cisco_ios", "port_channels")
    assert lags and all(lag["bundled_count"] <= len(lag["members"]) for lag in lags)


def test_mac_filter_args() -> None:
    all_rows = parse("cisco_ios", "mac_table")
    one = all_rows[0]
    hits = parse("cisco_ios", "mac_table", {"mac": one["mac"].replace(".", ":")})
    assert hits and all(h["mac"] == one["mac"] for h in hits)


# --- NX-OS / EOS / Junos / Comware / Huawei -----------------------------------------


def test_nxos() -> None:
    ifs = by(parse("cisco_nxos", "interfaces"), "name")
    assert ifs["Ethernet1/1"]["speed_mbps"] == 10000
    assert ifs["Ethernet1/3"]["status"] == "admin down"
    assert "description" not in ifs["Ethernet1/2"]  # "--" is no description
    macs = parse("cisco_nxos", "mac_table")
    assert [m["port"] for m in macs] == ["Ethernet1/1", "port-channel10"]  # sup-eth skipped
    (lag,) = parse("cisco_nxos", "port_channels")
    assert lag["name"] == "port-channel10" and lag["bundled_count"] == 1
    env = parse("cisco_nxos", "environment")
    assert env["healthy"] is False
    assert "power supply 2: Shutdown" in env["alerts"]


def test_eos() -> None:
    (n,) = parse("arista_eos", "lldp_neighbors")
    assert n["local_port"] == "Ethernet1" and n["system_name"] == "spine1"
    assert [m["port"] for m in parse("arista_eos", "mac_table")] == ["Ethernet1", "Port-Channel1"]
    optics = by(parse("arista_eos", "transceivers"), "interface")
    assert optics["Ethernet49"]["rx_power_dbm"] == -14.92
    (lag,) = parse("arista_eos", "port_channels")
    assert [m["bundled"] for m in lag["members"]] == [True, False]


def test_junos() -> None:
    lldp = by(parse("juniper_junos", "lldp_neighbors"), "local_port")
    assert lldp["ge-0/0/0"]["system_name"] == "core-ex4300"
    macs = parse("juniper_junos", "mac_table")
    assert {m["port"] for m in macs} == {"ge-0/0/0", "ge-0/0/5", "ae0"}  # unit stripped
    assert {m["type"] for m in macs} == {"dynamic"}
    (lag,) = parse("juniper_junos", "port_channels")
    assert lag["name"] == "ae0" and lag["bundled_count"] == 1


def test_comware() -> None:
    ifs = by(parse("hp_comware", "interfaces"), "name")
    assert ifs["Bridge-Aggregation1"]["speed_mbps"] == 2000
    assert ifs["GigabitEthernet1/0/3"]["status"] == "admin down"
    (n,) = parse("hp_comware", "lldp_neighbors")
    assert n["local_port"] == "Ten-GigabitEthernet1/0/49"
    macs = by(parse("hp_comware", "mac_table"), "mac")
    assert macs["00de.adbe.ef01"]["port"] == "Bridge-Aggregation1"


def test_huawei() -> None:
    ifs = by(parse("huawei", "interfaces"), "name")
    assert ifs["GigabitEthernet0/0/3"]["status"] == "admin down"
    detail = by(parse("huawei", "interfaces_detail"), "name")
    assert detail["GigabitEthernet0/0/1"]["std_counters"]["in_errors"] == 17
    macs = by(parse("huawei", "mac_table"), "mac")
    assert macs["00aa.bbcc.ddee"]["port"] == "GigabitEthernet0/0/1"
    (lag,) = parse("huawei", "port_channels")
    assert lag["name"] == "Eth-Trunk1" and lag["bundled_count"] == 1


# --- FortiGate / MikroTik / PAN-OS / Ubiquiti ---------------------------------------


def test_fortinet() -> None:
    v = parse("fortinet", "version")
    assert v == {
        "hostname": "fw-lf-01",
        "model": "FortiGate-100F",
        "software_version": "7.2.8",
        "build": "1639",
        "serial": "FG100FTK20000001",
    }
    ifs = by(parse("fortinet", "interfaces"), "name")
    assert ifs["wan1"]["up"] and ifs["wan1"]["speed_mbps"] == 1000
    assert ifs["dmz"]["status"] == "down"
    ips = by(parse("fortinet", "ip_interfaces"), "name")
    assert ips["internal1"]["ip_address"] == "10.10.0.1/24"
    assert "ip_address" not in ips["dmz"]  # 0.0.0.0 = unaddressed
    routes = by(parse("fortinet", "routes"), "prefix")
    assert routes["0.0.0.0/0"]["next_hops"][0] == {
        "via": "203.0.113.9", "interface": "wan1", "distance": 10, "metric": 0,
    }  # fmt: skip
    assert routes["10.10.0.0/24"]["connected"] == "internal1"


def test_mikrotik() -> None:
    v = parse("mikrotik_routeros", "version")
    assert v["model"] == "CRS326-24G-2S+" and v["software_version"].startswith("7.14")
    ifs = by(parse("mikrotik_routeros", "interfaces"), "name")
    assert ifs["ether1"]["status"] == "up" and ifs["ether2"]["description"] == "to-ap"
    assert ifs["ether3"]["status"] == "down"
    assert ifs["ether4"]["status"] == "admin down" and not ifs["ether4"]["enabled"]
    nbrs = by(parse("mikrotik_routeros", "lldp_neighbors"), "local_port")
    assert nbrs["ether2"]["system_name"] == "ap-office"  # "ether2,bridge" -> port
    assert nbrs["ether1"]["port_id"] == "sfp-sfpplus1"
    macs = parse("mikrotik_routeros", "mac_table")
    assert len(macs) == 3 and "bridge" not in {m["port"] for m in macs}  # local skipped
    routes = by(parse("mikrotik_routeros", "routes"), "prefix")
    assert routes["0.0.0.0/0"]["next_hops"][0]["via"] == "10.20.0.1"
    assert routes["10.20.0.0/24"]["connected"] == "bridge"
    (ip,) = parse("mikrotik_routeros", "ip_interfaces")
    assert ip == {"name": "bridge", "ip_address": "10.20.0.2/24"}


def test_panos() -> None:
    v = parse("paloalto_panos", "version")
    assert (v["model"], v["software_version"]) == ("PA-440", "11.1.4-h7")
    ifs = by(parse("paloalto_panos", "interfaces"), "name")
    assert ifs["ethernet1/1"]["status"] == "up" and ifs["ethernet1/3"]["status"] == "down"
    assert "speed" not in ifs["ethernet1/3"]  # [n/a]
    (n,) = parse("paloalto_panos", "lldp_neighbors")
    assert (n["local_port"], n["system_name"], n["port_id"]) == (
        "ethernet1/2", "core-6300", "1/1/48",
    )  # fmt: skip
    routes = by(parse("paloalto_panos", "routes"), "prefix")
    assert routes["10.10.0.0/24"]["connected"] == "ethernet1/2"  # "A C" with own IP
    assert routes["10.10.0.1/32"]["next_hops"] == []
    assert routes["0.0.0.0/0"]["next_hops"][0]["via"] == "203.0.113.1"
    (lag,) = parse("paloalto_panos", "port_channels")
    assert lag["name"] == "ae1" and [m["bundled"] for m in lag["members"]] == [True, False]


def test_ubiquiti() -> None:
    assert parse("ubiquiti_edgeswitch", "version")["model"] == "ES-24-Lite"
    assert [v["vlan_id"] for v in parse("ubiquiti_edgeswitch", "vlans")] == [1, 20]
    ifs = by(parse("ubiquiti_edgerouter", "interfaces"), "name")
    assert ifs["eth0"]["status"] == "up" and ifs["eth2"]["status"] == "down"
    assert ifs["eth3"]["status"] == "admin down"
    routes = by(parse("ubiquiti_edgerouter", "routes"), "prefix")
    assert routes["0.0.0.0/0"]["next_hops"][0]["via"] == "203.0.113.17"
    assert routes["10.30.0.0/24"]["connected"] == "eth1"


# --- through the tool layer -----------------------------------------------------------


class FakeTransport(Transport):
    name = "fake"

    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs

    def run(self, commands: list[str], *, fmt: str = "text") -> list[CommandResult]:  # type: ignore[override]
        return [CommandResult(command=c, output=self.outputs.get(c, "")) for c in commands]


@pytest.fixture
def ios_session(monkeypatch: pytest.MonkeyPatch) -> Any:
    def install(outputs: dict[str, str], device_type: str = "cisco_ios") -> None:
        entry = SwitchEntry(name="lab", host="10.0.0.10", username="u", password="p")
        session = SwitchSession(entry, get_driver(f"netmiko:{device_type}"), FakeTransport(outputs))
        monkeypatch.setattr(_common.ToolContext, "session", lambda self, s: session)

    return install


def _ctx() -> _common.ToolContext:
    return _common.ToolContext(mcp=None, gate=None, tls=None)  # type: ignore[arg-type]


async def test_tool_layer_parses_with_ntc(ios_session: Any) -> None:
    text = (FIXTURES / "cisco_ios" / "show_interfaces_status.txt").read_text("utf-8")
    ios_session({"show interfaces status": text})
    out = await _common.run_capability(_ctx(), None, "interfaces")
    assert out["platform"] == "netmiko:cisco_ios" and out["total"] > 0
    assert "parse_warning" not in out


async def test_unrecognised_format_returns_raw_with_warning(ios_session: Any) -> None:
    ios_session({"show mac address-table": "a new\nfirmware layout\nthe template\ndoes not know\n"})
    out = await _common.run_capability(_ctx(), None, "mac_table")
    assert out["items"] == []
    assert "parse_warning" in out and "raw" in out


async def test_unparseable_version_keeps_raw(ios_session: Any) -> None:
    ios_session({"show version": "Some Other OS 9.9\nmodel thing\n"})
    out = await _common.run_capability(_ctx(), None, "version")
    assert "raw" in out


# --- read-only command rules ----------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "ok"),
    [
        ("/ip arp print", True),
        ("/interface print detail without-paging", True),
        ("/ip   route print terse", True),
        ("/ppp secret print", False),  # prints secrets
        ("/interface wireguard print", False),
        ("/snmp community print", False),
        ("/user print", False),  # not on the read list
        ("/interface l2tp-client print detail", False),  # holds a password
        ("/tool e-mail print", False),
        ("/system script print", False),
        ("/routing ospf interface print", False),
        ("/interface bridge host print terse without-paging", True),
        ("/system resource print", True),
        ("/export", False),
        ("/system reboot", False),
        ("/ip address set 0 address=1.1.1.1", False),
        ("/ip arp print where interface=bridge", False),
        ("/ip arp print; /system reboot", False),
        ("show ip arp", False),
    ],
)
def test_routeros_read_only(command: str, ok: bool) -> None:
    cmd, err = get_driver("netmiko:mikrotik_routeros").validate_read_command(command)
    assert (cmd is not None) is ok, err


def test_panos_config_and_fortigate_show_refused() -> None:
    pan = get_driver("netmiko:paloalto_panos")
    assert pan.validate_read_command("show config running")[0] is None
    assert pan.validate_read_command("show system info")[0] == "show system info"
    forti = get_driver("netmiko:fortinet")
    assert forti.validate_read_command("show full-configuration")[0] is None
    assert forti.validate_read_command("get system status")[0] == "get system status"
    assert forti.validate_read_command("get router info routing-table all")[0]
    for cmd in (
        "get system admin",
        "get vpn certificate local",
        "get user local",
        "get system statusx",
        "get vpn ssl settings",
    ):
        assert forti.validate_read_command(cmd)[0] is None, cmd


# --- FortiGate session never writes configuration -----------------------------------


def test_fortinet_session_refuses_to_change_console_output(monkeypatch: pytest.MonkeyPatch) -> None:
    from netmiko.base_connection import BaseConnection

    from switch_mcp.transports.netmiko_ssh import ReadOnlyRefusal, read_only_class

    assert read_only_class("cisco_ios") is None
    cls = read_only_class("fortinet")
    assert cls is not None
    sent: list[str] = []
    conn = object.__new__(cls)
    conn._vdoms = False  # type: ignore[attr-defined]
    monkeypatch.setattr(
        cls, "send_multiline", lambda self, cmds, **_: sent.extend(cmds) or "", raising=False
    )
    for base in cls.__mro__[2:]:  # everything above FortinetSSH: no real session here
        if "cleanup" in vars(base):
            monkeypatch.setattr(base, "cleanup", lambda self, command="exit": None)
    monkeypatch.setattr(BaseConnection, "disconnect", lambda self: None)

    conn._output_mode = "standard"  # type: ignore[attr-defined]
    assert conn.disable_paging() == ""  # type: ignore[attr-defined]

    conn._output_mode = "more"  # type: ignore[attr-defined]
    with pytest.raises(ReadOnlyRefusal, match="set output standard"):
        conn.disable_paging()  # type: ignore[attr-defined]

    conn._original_output_mode = "more"  # type: ignore[attr-defined]
    conn.cleanup()  # type: ignore[attr-defined]
    assert sent == []  # no 'config system console' either way


# --- redaction for the newly covered OSes ---------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "enable secret 9 $9$SECRETVALUE",
        "username bob privilege 15 secret 5 $1$SECRETVALUE",
        " password 7 SECRETVALUE",
        "snmp-server community SECRETVALUE RO",
        '            encrypted-password "$6$SECRETVALUE";',
        '        authentication-key "$9$SECRETVALUE";',
        " local-user admin password irreversible-cipher $1a$SECRETVALUE$",
        " snmp-agent community read cipher %^%#SECRETVALUE%^%#",
        " snmp-agent community write simple SECRETVALUE",
        " password hash $h$6$SECRETVALUE",
        " key cipher $c$3$SECRETVALUE",
        "        set password ENC SH2SECRETVALUE",
        "        set passwd ENC SECRETVALUE",
        "        set psksecret ENC SECRETVALUE",
        "/user add name=x password=SECRETVALUE",
        "/interface wireless security-profiles add wpa2-pre-shared-key=SECRETVALUE",
        '/ppp secret add name=a secret="SECRETVALUE"',
        '/interface wireguard add private-key="SECRETVALUE"',
    ],
)
def test_vendor_secrets_are_redacted(line: str) -> None:
    out = redact_config(line)
    assert "SECRETVALUE" not in out and MASK in out
    assert redact_config(out) == out  # idempotent


def test_pem_private_keys_are_redacted() -> None:
    key = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFSECRETVALUE\nabc\n"
    whole = f'set private-key "{key}-----END ENCRYPTED PRIVATE KEY-----"\nnext\n'
    out = redact_config(whole)
    assert "SECRETVALUE" not in out and "next" in out and redact_config(out) == out
    assert "SECRETVALUE" not in redact_config(f'set private-key "{key}')  # cut off


def test_running_config_capability_redacts() -> None:
    cap = get_driver("netmiko:huawei").capability("running_config")
    assert cap is not None and cap.parse is not None
    text = " local-user admin password irreversible-cipher $1a$SECRETVALUE$\n"
    out = cap.parse([CommandResult(command="display current-configuration", output=text)], {})
    assert "SECRETVALUE" not in out
