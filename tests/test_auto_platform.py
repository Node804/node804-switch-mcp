"""Default platform is 'auto': detected over SSH, never a silent FSOS default."""

from __future__ import annotations

from typing import Any, ClassVar

import pytest

from switch_mcp import session as sess
from switch_mcp.config import switches as cfg
from switch_mcp.config.switches import SwitchEntry
from switch_mcp.drivers.registry import canonical_platform


def _entry(**kw: Any) -> SwitchEntry:
    return SwitchEntry(name="sw", host="10.0.0.9", username="u", password="p", **kw)


def test_unset_platform_is_auto() -> None:
    assert _entry().platform == "auto"
    assert canonical_platform(None) == "auto"
    assert canonical_platform("AUTO") == "auto"


def test_env_fallback_defaults_to_auto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cfg, "_entries", [])
    monkeypatch.setenv("SWITCH_HOST", "10.0.0.9")
    monkeypatch.setenv("SWITCH_USERNAME", "u")
    monkeypatch.setenv("SWITCH_PASSWORD", "p")
    monkeypatch.delenv("SWITCH_PLATFORM", raising=False)
    entry = cfg.resolve_switch(None)
    assert entry is not None and entry.platform == "auto"


@pytest.fixture
def auto_switch(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int]]:
    """An 'auto' switch, a stub transport, and a recorder of detection calls."""
    sess.reset_sessions()
    monkeypatch.setattr(cfg, "_entries", [_entry()])
    monkeypatch.setattr(sess, "build_transport", lambda *_a: _StubTransport())
    calls: list[tuple[str, int]] = []
    yield calls  # type: ignore[misc]
    sess.reset_sessions()


class _StubTransport:
    name = "stub"

    def close(self) -> None:
        pass


def _detect_as(monkeypatch: pytest.MonkeyPatch, calls: list[Any], result: str | None) -> None:
    from switch_mcp import detect

    def fake(host: str, port: int, logins: list[tuple[str, str]]) -> tuple[str | None, str]:
        calls.append((host, port))
        assert logins == [("u", "p")]  # the switch's own login, nothing else
        return result, "logged in as 'u'"

    monkeypatch.setattr(detect, "detect_device_type", fake)


def test_auto_detects_once_and_caches(
    monkeypatch: pytest.MonkeyPatch, auto_switch: list[Any]
) -> None:
    _detect_as(monkeypatch, auto_switch, "hp_procurve")
    s1 = sess.get_session("sw", None)  # type: ignore[arg-type]
    assert s1.driver.platform == "arubaos-switch"  # Netmiko name -> our driver
    sess._cache.clear()  # force a rebuild: detection must still not repeat
    s2 = sess.get_session("sw", None)  # type: ignore[arg-type]
    assert s2.driver.platform == "arubaos-switch"
    assert auto_switch == [("10.0.0.9", 22)]
    assert sess.detected_platform(_entry()) == "arubaos-switch"


def test_auto_unknown_os_uses_netmiko(
    monkeypatch: pytest.MonkeyPatch, auto_switch: list[Any]
) -> None:
    _detect_as(monkeypatch, auto_switch, "cisco_ios")
    assert sess.get_session("sw", None).driver.platform == "netmiko:cisco_ios"  # type: ignore[arg-type]


def test_auto_detection_failure_is_an_error(
    monkeypatch: pytest.MonkeyPatch, auto_switch: list[Any]
) -> None:
    _detect_as(monkeypatch, auto_switch, None)
    with pytest.raises(sess.ResolveError, match=r"could not be detected.*--platform"):
        sess.get_session("sw", None)  # type: ignore[arg-type]
    assert sess.detected_platform(_entry()) is None  # nothing cached; next call retries


def test_setup_add_defaults_to_auto() -> None:
    from switch_mcp.setup import build_parser

    args = build_parser().parse_args(["add", "sw", "10.0.0.9"])
    assert args.platform == "auto"


# --- detection uses the same host-key policy as every SSH session ------------------


class _FakeDetect:
    seen: ClassVar[list[dict[str, Any]]] = []
    fail: ClassVar[Exception | None] = None

    def __init__(self, **kw: Any) -> None:
        _FakeDetect.seen.append(kw)
        if _FakeDetect.fail is not None:
            raise _FakeDetect.fail
        self.potential_matches = {"cisco_ios": 99}
        self.connection = self

    def autodetect(self) -> str:
        return "cisco_ios"

    def disconnect(self) -> None:
        pass


@pytest.fixture
def fake_sshdetect(monkeypatch: pytest.MonkeyPatch) -> type[_FakeDetect]:
    import netmiko

    _FakeDetect.seen, _FakeDetect.fail = [], None
    monkeypatch.setattr(netmiko, "SSHDetect", _FakeDetect)
    return _FakeDetect


def test_detect_tofu_by_default(fake_sshdetect: type[_FakeDetect], tmp_path: Any) -> None:
    from switch_mcp.detect import detect_device_type

    kh = tmp_path / "known_hosts"
    best, _ = detect_device_type("h", 22, [("u", "p")], known_hosts=kh)
    assert best == "cisco_ios"
    kw = fake_sshdetect.seen[0]
    assert kw["ssh_strict"] is False and kw["alt_host_keys"] is True
    assert kw["alt_key_file"] == str(kh)


def test_detect_strict(fake_sshdetect: type[_FakeDetect], tmp_path: Any) -> None:
    from switch_mcp.detect import detect_device_type

    detect_device_type("h", 22, [("u", "p")], host_key_policy="strict", known_hosts=tmp_path / "k")
    assert fake_sshdetect.seen[0]["ssh_strict"] is True


def test_detect_refuses_changed_host_key(fake_sshdetect: type[_FakeDetect], tmp_path: Any) -> None:
    from switch_mcp.detect import detect_device_type

    class BadHostKeyException(Exception):
        pass

    fake_sshdetect.fail = BadHostKeyException("Host key for server 'h' does not match")
    best, note = detect_device_type("h", 22, [("u", "p"), ("u2", "p2")], known_hosts=tmp_path / "k")
    assert best is None and "CHANGED" in note
    assert len(fake_sshdetect.seen) == 1  # stopped: no second login offered to that host
