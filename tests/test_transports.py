from __future__ import annotations

import json

import httpx
import pytest
import respx

from switch_mcp.transports import AutoTransport, CommandResult, Transport, TransportError
from switch_mcp.transports.rpc import RpcTransport

URL = "http://10.0.0.10:80/command-api"


@respx.mock
def test_rpc_request_shape_and_results() -> None:
    route = respx.post(URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": "x",
                "result": [
                    {"sourceDetails": "FS Software, S5850C-12XMS2C, Version 7.4\n"},
                    {"sourceDetails": "", "errorCode": -3004, "errorDesc": "% Invalid input"},
                ],
            },
        )
    )
    t = RpcTransport("10.0.0.10", "mcp", "secret")
    out = t.run(["show version", "show bogus"])
    body = json.loads(route.calls[0].request.content)
    assert body["method"] == "executeCmds"
    assert body["jsonrpc"] == "2.0"
    assert body["params"] == [
        {"format": "text", "version": 1, "cmds": ["show version", "show bogus"]}
    ]
    assert route.calls[0].request.headers["authorization"].startswith("Basic ")
    assert out[0].ok and "S5850C" in out[0].output
    assert not out[1].ok and out[1].error_code == -3004


@respx.mock
def test_rpc_401_is_not_retryable() -> None:
    respx.post(URL).mock(return_value=httpx.Response(401))
    with pytest.raises(TransportError) as ei:
        RpcTransport("10.0.0.10", "mcp", "bad").run(["show version"])
    assert not ei.value.retryable_with_other_transport


@respx.mock
def test_rpc_connect_error_is_retryable_and_redacted() -> None:
    respx.post(URL).mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(TransportError) as ei:
        RpcTransport("10.0.0.10", "mcp", "secret").run(["show version"])
    assert ei.value.retryable_with_other_transport
    assert "secret" not in ei.value.message


@respx.mock
def test_rpc_json_format_returns_data() -> None:
    respx.post(URL).mock(
        return_value=httpx.Response(
            200, json={"result": [{"sourceDetails": "x", "interfaces": [{"name": "eth-0-1"}]}]}
        )
    )
    out = RpcTransport("10.0.0.10", "u", "p").run(["show interface status"], fmt="json")
    assert out[0].data == {"interfaces": [{"name": "eth-0-1"}]}


class _Fake(Transport):
    def __init__(self, name: str, exc: TransportError | None = None) -> None:
        self.name = name
        self.exc = exc
        self.calls = 0

    def run(self, commands: list[str], *, fmt: str = "text") -> list[CommandResult]:  # type: ignore[override]
        self.calls += 1
        if self.exc:
            raise self.exc
        return [CommandResult(command=c, output=self.name) for c in commands]


def test_auto_falls_back_only_when_unavailable() -> None:
    rpc = _Fake("rpc", TransportError("refused", retryable_with_other_transport=True))
    ssh = _Fake("ssh")
    auto = AutoTransport(rpc, ssh)
    assert auto.run(["show version"])[0].output == "ssh"
    assert auto.active_name == "ssh"
    auto.run(["show version"])
    assert rpc.calls == 1  # remembered; not re-probed

    auth_fail = AutoTransport(_Fake("rpc", TransportError("401")), _Fake("ssh"))
    with pytest.raises(TransportError):
        auth_fail.run(["show version"])
