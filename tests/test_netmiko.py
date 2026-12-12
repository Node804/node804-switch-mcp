"""Netmiko fallback: driver resolution, SSH engine choice, and the transport wrapper."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from switch_mcp.config.switches import SwitchEntry
from switch_mcp.drivers import get_driver
from switch_mcp.drivers.registry import canonical_platform, is_generic
from switch_mcp.session import ResolveError, resolve_ssh_engine
from switch_mcp.transports.base import TransportError
from switch_mcp.transports.netmiko_ssh import NetmikoTransport

# --- resolution: our driver if we have one, Netmiko otherwise -----------------------


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("hp_procurve", "arubaos-switch"),  # Netmiko's name for an OS we cover
        ("aruba_aoscx", "aoscx"),
        ("fiberstore_fsosv2", "fsos"),
        ("s5850c", "fsos"),
        ("cisco_ios", "netmiko:cisco_ios"),  # no driver of ours
        ("netmiko:cisco_ios", "netmiko:cisco_ios"),
        ("netmiko:hp_procurve", "netmiko:hp_procurve"),  # explicit opt-out of our driver
        ("not-a-real-os", None),
    ],
)
def test_platform_resolution(given: str, expected: str | None) -> None:
    assert canonical_platform(given) == expected


def test_generic_driver_capabilities_and_vendor_read_verb() -> None:
    ios = get_driver("cisco_ios")
    huawei = get_driver("huawei")
    other = get_driver("dell_os10")  # no ntc-templates coverage
    assert ios is not None and is_generic(ios)
    # ntc-templates coverage: the structured tools the composite diagnostics use.
    assert {"interfaces", "interfaces_detail", "lldp_neighbors", "mac_table", "arp"} <= set(
        ios.capabilities()
    )
    # Uncovered OS: text tools only, nothing structured guessed.
    assert other is not None
    assert set(other.capabilities()) == {"version", "running_config", "logs"}
    assert ios.validate_read_command("show ip interface brief")[0] is not None
    assert ios.validate_read_command("configure terminal")[0] is None
    assert huawei is not None and huawei.read_verbs == ("display",)
    assert huawei.validate_read_command("display version")[0] == "display version"


# --- SSH engine choice ------------------------------------------------------------------


def entry(platform: str, **kw: Any) -> SwitchEntry:
    return SwitchEntry(
        name="sw", host="10.0.0.1", username="u", password="p", platform=platform, **kw
    )


def test_engine_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWITCH_SSH_ENGINE", raising=False)
    aruba = get_driver("arubaos-switch")
    ios = get_driver("cisco_ios")
    assert aruba and ios
    assert resolve_ssh_engine(entry("arubaos-switch"), aruba) == ("native", None)
    assert resolve_ssh_engine(entry("cisco_ios"), ios) == ("netmiko", "cisco_ios")


def test_env_forces_netmiko_but_per_switch_native_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWITCH_SSH_ENGINE", "netmiko")
    aruba = get_driver("arubaos-switch")
    assert aruba
    assert resolve_ssh_engine(entry("arubaos-switch"), aruba) == ("netmiko", "hp_procurve")
    pinned = entry("arubaos-switch", ssh_engine="native")
    assert resolve_ssh_engine(pinned, aruba) == ("native", None)


def test_per_switch_netmiko_and_type_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWITCH_SSH_ENGINE", raising=False)
    fsos = get_driver("fsos")
    assert fsos
    e = entry("fsos", ssh_engine="netmiko", netmiko_device_type="centec_os")
    assert resolve_ssh_engine(e, fsos) == ("netmiko", "centec_os")
    assert resolve_ssh_engine(entry("fsos", ssh_engine="netmiko"), fsos) == (
        "netmiko",
        "fiberstore_fsosv2",
    )


def test_bad_env_value_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWITCH_SSH_ENGINE", "telnet")
    aruba = get_driver("arubaos-switch")
    assert aruba
    with pytest.raises(ResolveError):
        resolve_ssh_engine(entry("arubaos-switch"), aruba)


# --- transport wrapper --------------------------------------------------------------------


class FakeClient:
    def __init__(self) -> None:
        self.saved: list[str] = []

    def save_host_keys(self, path: str) -> None:
        self.saved.append(path)


class FakeConn:
    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs
        self.sent: list[str] = []
        self.disconnected = False
        self.remote_conn_pre = FakeClient()

    def send_command(self, cmd: str, **_: Any) -> str:
        self.sent.append(cmd)
        if cmd == "boom":
            raise OSError("socket closed")
        return self.outputs.get(cmd, "")

    def disconnect(self) -> None:
        self.disconnected = True


def make(
    tmp_path: Path, policy: str, conn: FakeConn
) -> tuple[NetmikoTransport, list[dict[str, Any]]]:
    seen: list[dict[str, Any]] = []

    def factory(**params: Any) -> FakeConn:
        seen.append(params)
        return conn

    t = NetmikoTransport(
        "10.0.0.1",
        "u",
        "p",
        device_type="cisco_ios",
        host_key_policy=policy,
        known_hosts=tmp_path / "known_hosts",
        connect=factory,
    )
    return t, seen


def test_tofu_loads_and_saves_our_known_hosts(tmp_path: Path) -> None:
    conn = FakeConn({"show version": "Cisco IOS Software, Version 15.2"})
    t, seen = make(tmp_path, "tofu", conn)
    res = t.run(["show version"])
    assert res[0].output.startswith("Cisco IOS") and res[0].error is None
    assert seen[0]["ssh_strict"] is False and seen[0]["alt_host_keys"] is True
    assert seen[0]["alt_key_file"] == str(tmp_path / "known_hosts")
    assert seen[0]["use_keys"] is False and seen[0]["allow_agent"] is False
    assert conn.remote_conn_pre.saved == [str(tmp_path / "known_hosts")]
    assert conn.disconnected


def test_strict_and_insecure_policies(tmp_path: Path) -> None:
    conn = FakeConn({})
    t, seen = make(tmp_path, "strict", conn)
    t.run(["show clock"])
    assert seen[0]["ssh_strict"] is True and conn.remote_conn_pre.saved == []
    conn2 = FakeConn({})
    t2, seen2 = make(tmp_path, "insecure", conn2)
    t2.run(["show clock"])
    assert "alt_host_keys" not in seen2[0] and conn2.remote_conn_pre.saved == []


def test_command_errors_and_rest_paths(tmp_path: Path) -> None:
    conn = FakeConn({"show bogus": "% Invalid input detected at '^' marker."})
    t, _ = make(tmp_path, "tofu", conn)
    res = t.run(["show bogus", "GET /system"])
    assert res[0].error and "Invalid input" in res[0].error
    assert res[1].error and "REST-only" in res[1].error
    assert conn.sent == ["show bogus"]


def test_failure_mid_batch_still_disconnects(tmp_path: Path) -> None:
    conn = FakeConn({})
    t, _ = make(tmp_path, "tofu", conn)
    with pytest.raises(TransportError):
        t.run(["show clock", "boom"])
    assert conn.disconnected


@pytest.mark.parametrize(
    ("exc", "fragment"),
    [
        (type("BadHostKeyException", (Exception,), {})("x"), "CHANGED"),
        (type("NetmikoAuthenticationException", (Exception,), {})("bad"), "authentication failed"),
        (
            type("NetmikoTimeoutException", (Exception,), {})("TCP connection timed out"),
            "timed out",
        ),
    ],
)
def test_connect_errors_are_mapped(tmp_path: Path, exc: Exception, fragment: str) -> None:
    def factory(**_: Any) -> Any:
        raise exc

    t = NetmikoTransport(
        "10.0.0.1", "u", "p", device_type="cisco_ios", known_hosts=tmp_path / "kh", connect=factory
    )
    with pytest.raises(TransportError) as err:
        t.run(["show clock"])
    assert fragment in err.value.message


def test_missed_echo_is_retried_without_verification(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []

    class EchoFlaky(FakeConn):
        def send_command(self, cmd: str, **kw: Any) -> str:
            calls.append(kw)
            if kw.get("cmd_verify", True):
                raise OSError("The command echo was not detected within the read timeout.")
            return "System Name : core"

    t, _ = make(tmp_path, "tofu", EchoFlaky({}))
    res = t.run(["show system"])
    assert res[0].output == "System Name : core"
    assert [c.get("cmd_verify", True) for c in calls] == [True, False]


@pytest.mark.parametrize(
    ("banner", "expected"),
    [
        (
            "Fiberstore Software, S5850C, Version 3.0.17\nCopyright (C) Fiberstore.",
            "fiberstore_fsosv2",
        ),
        ("FSOS Software, S5850C, Version 3.3.1.2.2\nCopyright (C) FS.COM.", "fiberstore_fsosv2"),
        (
            "Image stamp:    /ws/swbuildm/rel_richmond_qaoff/code/build/bom\n"
            "                May 26 2016 09:35:21\n                KB.16.01.0007\n",
            "hp_procurve",
        ),
        ("Cisco IOS Software, C2960 Software", None),
    ],
)
def test_our_detection_signatures(banner: str, expected: str | None) -> None:
    from switch_mcp.detect import our_signature as _our_signature

    class Guesser:
        def _send_command_wrapper(self, _cmd: str) -> str:
            return "show version\n" + banner

    assert _our_signature(Guesser()) == expected
    if expected:
        assert canonical_platform(expected) in ("fsos", "arubaos-switch")
