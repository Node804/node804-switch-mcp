"""Per-platform shared logins: per-switch -> platform -> global -> env."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from switch_mcp.config import switches as cfg


@pytest.fixture
def fake_keychain(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[tuple[str, str], str]:
    store: dict[tuple[str, str], str] = {}
    monkeypatch.setattr(cfg.keyring, "get_password", lambda s, a: store.get((s, a)))
    monkeypatch.setattr(cfg.keyring, "set_password", lambda s, a, p: store.__setitem__((s, a), p))
    monkeypatch.setenv("SWITCH_SWITCHES_CONFIG", str(tmp_path / "switches.json"))
    monkeypatch.delenv("SWITCH_PASSWORD", raising=False)
    monkeypatch.delenv("SWITCH_USERNAME", raising=False)
    return store


def write(tmp_path: Path, data: dict[str, object]) -> None:
    (tmp_path / "switches.json").write_text(json.dumps(data), encoding="utf-8")


def test_platform_login_applies_only_to_that_platform(
    fake_keychain: dict[tuple[str, str], str], tmp_path: Path
) -> None:
    svc = cfg.KEYRING_SERVICE
    fake_keychain[(svc, "__default__")] = "fs-pass"
    fake_keychain[(svc, "__platform__:aoscx")] = "cx-pass"
    write(
        tmp_path,
        {
            "defaults": {"username": "admin"},
            "platform_defaults": {"aoscx": {"username": "cxro"}},
            "switches": [
                {"name": "fs1", "host": "10.0.0.1", "platform": "s5850c"},
                {"name": "cx1", "host": "10.0.0.2", "platform": "jl724a"},  # alias -> aoscx
                {"name": "cx2", "host": "10.0.0.3", "platform": "aoscx", "username": "other"},
            ],
        },
    )
    cfg.load_switch_config()
    fs1, cx1, cx2 = (cfg.resolve_switch(n) for n in ("fs1", "cx1", "cx2"))
    assert fs1 and (fs1.username, fs1.password) == ("admin", "fs-pass")
    assert cx1 and (cx1.username, cx1.password) == ("cxro", "cx-pass")
    # A per-switch username still wins; the platform password is the fallback.
    assert cx2 and (cx2.username, cx2.password) == ("other", "cx-pass")


def test_per_switch_password_beats_platform(
    fake_keychain: dict[tuple[str, str], str], tmp_path: Path
) -> None:
    svc = cfg.KEYRING_SERVICE
    fake_keychain[(svc, "__platform__:aoscx")] = "cx-pass"
    fake_keychain[(svc, "cx1")] = "own-pass"
    write(
        tmp_path,
        {
            "platform_defaults": {"aoscx": {"username": "cxro"}},
            "switches": [{"name": "cx1", "host": "10.0.0.2", "platform": "aoscx"}],
        },
    )
    cfg.load_switch_config()
    cx1 = cfg.resolve_switch("cx1")
    assert cx1 and cx1.password == "own-pass"


def test_save_platform_defaults_stores_password_in_keychain(
    fake_keychain: dict[tuple[str, str], str], tmp_path: Path
) -> None:
    p = cfg.save_platform_defaults("Aruba-CX", username="cxro", password="cx-pass")
    assert p == "aoscx"
    assert fake_keychain[(cfg.KEYRING_SERVICE, "__platform__:aoscx")] == "cx-pass"
    saved = json.loads((tmp_path / "switches.json").read_text(encoding="utf-8"))
    assert saved["platform_defaults"] == {"aoscx": {"username": "cxro"}}  # no plaintext
    assert cfg.get_platform_default("aoscx") == {
        "platform": "aoscx",
        "username": "cxro",
        "password_set": True,
    }
