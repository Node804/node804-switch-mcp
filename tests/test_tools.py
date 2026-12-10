"""Tool-layer tests with a fake transport — no switch needed."""

from __future__ import annotations

from typing import Any

import pytest

from switch_mcp.drivers import get_driver
from switch_mcp.drivers.fsos import FsosDriver
from switch_mcp.session import SwitchSession
from switch_mcp.tools import _common
from switch_mcp.transports import CommandResult, Transport

from .test_fsos_parsers import INTERFACES


class FakeTransport(Transport):
    name = "fake"

    def __init__(self, outputs: dict[str, str], errors: dict[str, str] | None = None) -> None:
        self.outputs = outputs
        self.errors = errors or {}
        self.sent: list[str] = []

    def run(self, commands: list[str], *, fmt: str = "text") -> list[CommandResult]:  # type: ignore[override]
        self.sent.extend(commands)
        return [
            CommandResult(command=c, output=self.outputs.get(c, ""), error=self.errors.get(c))
            for c in commands
        ]


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Any:
    from switch_mcp.config.switches import SwitchEntry

    holder: dict[str, Any] = {}

    def install(outputs: dict[str, str], errors: dict[str, str] | None = None) -> FakeTransport:
        t = FakeTransport(outputs, errors)
        entry = SwitchEntry(name="lab", host="10.0.0.10", username="u", password="p")
        session = SwitchSession(entry, FsosDriver(), t)
        monkeypatch.setattr(_common.ToolContext, "session", lambda self, s: session)
        holder["t"] = t
        return t

    return install


def _ctx() -> _common.ToolContext:
    return _common.ToolContext(mcp=None, gate=None, tls=None)  # type: ignore[arg-type]


async def test_list_capability_lean_and_pattern(fake: Any) -> None:
    fake({"show interface status": INTERFACES})
    out = await _common.run_capability(_ctx(), None, "interfaces", pattern="0-1")
    assert out["total"] == 2  # eth-0-1, eth-0-13
    assert "up" not in out["items"][0]  # not in lean whitelist
    assert out["platform"] == "fsos"


async def test_unparseable_output_returns_raw_not_empty(fake: Any) -> None:
    fake({"show vlan brief": "line a\nline b\nline c\nline d\nsome new firmware layout"})
    out = await _common.run_capability(_ctx(), None, "vlans")
    assert out["items"] == []
    assert "parse_warning" in out and "raw" in out


async def test_command_error_surfaces(fake: Any) -> None:
    fake({}, errors={"show ip route": "unsupported command"})
    out = await _common.run_capability(_ctx(), None, "routes")
    assert "error" in out and "unsupported" in out["error"]


async def test_bad_interface_rejected_before_send(fake: Any) -> None:
    t = fake({})
    out = await _common.run_capability(
        _ctx(), None, "interface_detail", {"interface": "eth-0-1; reload"}
    )
    assert "error" in out
    assert t.sent == []


async def test_text_capability_filters_and_pages(fake: Any) -> None:
    cfg = "\n".join(f"line {i}" for i in range(50)) + "\nsnmp-server community x"
    fake({"show running-config": cfg})
    out = await _common.run_capability(_ctx(), None, "running_config", pattern="snmp")
    assert out["total_lines"] == 1 and "snmp" in out["output"]


@pytest.mark.parametrize(
    "cmd,ok",
    [
        ("show interface status", True),
        ("show running-config | include snmp", True),
        ("  show   version ", True),
        ("configure terminal", False),
        ("show version; reload", False),
        ("show version\nreload", False),
        ("show run | redirect flash:/x", False),
        ("reload", False),
        ("show", False),
        ("copy running-config startup-config", False),
    ],
)
def test_read_command_validation(cmd: str, ok: bool) -> None:
    norm, err = FsosDriver().validate_read_command(cmd)
    assert (err is None) is ok, err
    if ok:
        assert norm and "  " not in norm


def test_driver_aliases() -> None:
    d = get_driver("S5850C-12XMS2C")
    assert d is not None and d.platform == "fsos"
    # No platform means 'auto' (detected over SSH), never a silent FSOS default.
    assert get_driver(None) is None
    assert get_driver("auto") is None
    assert get_driver("nonexistent-os") is None


async def test_header_only_table_is_genuinely_empty(fake: Any) -> None:
    fake(
        {
            "show channel-group summary": "port-channel group-mode: flexible\n\nFlags: ...\n"
            "Mode: ...\nAggregator Name  Mode      Protocol     Ports\n----------------+---------"
        }
    )
    out = await _common.run_capability(_ctx(), None, "port_channels")
    assert out["items"] == [] and "parse_warning" not in out
