"""AOS-CX REST transport: version pinning, login/logout discipline, CLI split."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from switch_mcp.drivers import get_driver
from switch_mcp.drivers.aoscx import parse_version
from switch_mcp.transports.base import CommandResult, OutputFormat, Transport, TransportError
from switch_mcp.transports.rest import CertPinStore, RestTransport

VERSIONS = {
    "latest": {"version": "v10.13", "prefix": "/rest/v10.13"},
    "v10.04": {"version": "v10.04", "prefix": "/rest/v10.04"},
    "v10.08": {"version": "v10.08", "prefix": "/rest/v10.08"},
}


class FakeSwitch:
    def __init__(self, *, login_status: int = 200) -> None:
        self.calls: list[str] = []
        self.login_status = login_status

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(f"{request.method} {path}")
        if path == "/rest":
            return httpx.Response(200, json=VERSIONS)
        if path.endswith("/login"):
            body = dict(x.split("=") for x in request.content.decode().split("&"))
            assert body["username"] == "ro"
            return httpx.Response(self.login_status)
        if path.endswith("/logout"):
            return httpx.Response(200)
        if path == "/rest/v10.08/system":
            return httpx.Response(200, json={"hostname": "LF-TR1-CORE", "boot_time": 0})
        if path == "/rest/v10.08/system/explode":
            raise httpx.ReadTimeout("boom")
        return httpx.Response(404)

    def transport(self, cli: Transport | None = None) -> RestTransport:
        return RestTransport(
            "10.0.0.1",
            "ro",
            "secret",
            transport=httpx.MockTransport(self.handler),
            cli=cli,
        )


class FakeCli(Transport):
    name = "ssh"

    def __init__(self) -> None:
        self.seen: list[str] = []

    def run(self, commands: list[str], *, fmt: OutputFormat = "text") -> list[CommandResult]:
        self.seen.extend(commands)
        return [CommandResult(command=c, output=f"cli:{c}") for c in commands]


def test_pins_v1008_and_logs_in_and_out() -> None:
    sw = FakeSwitch()
    res = sw.transport().run(["GET /system", "GET /system/nothing"])
    assert res[0].data == {"hostname": "LF-TR1-CORE", "boot_time": 0}
    assert res[1].error_code == 404
    assert sw.calls == [
        "GET /rest",
        "POST /rest/v10.08/login",
        "GET /rest/v10.08/system",
        "GET /rest/v10.08/system/nothing",
        "POST /rest/v10.08/logout",
    ]


def test_logout_even_when_a_request_fails() -> None:
    sw = FakeSwitch()
    with pytest.raises(TransportError):
        sw.transport().run(["GET /system/explode"])
    assert sw.calls[-1] == "POST /rest/v10.08/logout"


def test_bad_credentials_are_not_retryable() -> None:
    sw = FakeSwitch(login_status=401)
    with pytest.raises(TransportError) as exc:
        sw.transport().run(["GET /system"])
    assert "401" in exc.value.message and not exc.value.retryable_with_other_transport
    assert not any(c.endswith("/logout") for c in sw.calls)


def test_mixed_batch_keeps_order_and_routes_cli_to_ssh() -> None:
    sw, cli = FakeSwitch(), FakeCli()
    res = sw.transport(cli=cli).run(["show running-config", "GET /system", "show version"])
    assert [r.command for r in res] == ["show running-config", "GET /system", "show version"]
    assert res[0].output == "cli:show running-config" and res[1].data["hostname"] == "LF-TR1-CORE"
    assert cli.seen == ["show running-config", "show version"]


def test_cli_without_ssh_is_a_clear_error() -> None:
    with pytest.raises(TransportError, match="SSH"):
        FakeSwitch().transport().run(["show version"])


def test_pin_store_roundtrip(tmp_path: Path) -> None:
    pem = (Path(__file__).parent / "fixtures" / "aoscx" / "selfsigned.pem").read_text()
    store = CertPinStore(tmp_path)
    assert store.get("10.0.0.1", 443) is None
    store.put("10.0.0.1", 443, pem)
    assert store.get("10.0.0.1", 443) == pem
    assert len(CertPinStore.fingerprint(pem)) == 64


def test_driver_registered_and_version_parser_is_tolerant() -> None:
    driver = get_driver("JL724B")
    assert driver is not None and driver.platform == "aoscx"
    assert driver.validate_interface("1/1/49") is None
    assert driver.validate_interface("lag1") is None
    results = [
        CommandResult(
            command="GET /system?attributes=hostname",
            output="",
            data={"hostname": "LF-TR1-CORE", "software_version": "ML.10.13.1080"},
        ),
        CommandResult(
            command="GET /system/subsystems?attributes=product_info&depth=2",
            data=json.loads(
                '{"chassis,1": {"product_info": {"product_name": "6200F 24G 4SFP+",'
                ' "serial_number": "SG35LN219C", "part_number": "JL724A"}}}'
            ),
        ),
    ]
    v = parse_version(results)
    assert v == {
        "hostname": "LF-TR1-CORE",
        "software_version": "ML.10.13.1080",
        "model": "6200F 24G 4SFP+",
        "product_number": "JL724A",
        "serial": "SG35LN219C",
    }
