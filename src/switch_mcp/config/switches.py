"""Multi-switch registry for switch-mcp.

Sources, in priority order:

1. ``switches.json`` (``$SWITCH_SWITCHES_CONFIG`` or
   ``~/.config/switch-mcp/switches.json``)::

       {
         "defaults": {"username": "mcp", "transport": "auto"},
         "switches": [
           {"name": "core-a", "host": "10.0.0.10", "platform": "s5850c-12xms2c"},
           {"name": "idf-2",  "host": "10.0.0.22", "transport": "ssh", "ssh_port": 22}
         ]
       }

   Passwords live in the OS keychain (service ``switch-mcp``; account =
   switch name, or ``__default__`` for the shared password). A plaintext
   ``password`` in the file is migrated to the keychain on first load.
2. ``SWITCH_HOST`` / ``SWITCH_USERNAME`` / ``SWITCH_PASSWORD`` (+ optional ``SWITCH_PLATFORM``,
   ``SWITCH_TRANSPORT``) — single-switch fallback when no file exists.

Per-entry fields: ``platform`` (driver name or alias, ``netmiko:<type>``, or
``auto`` = detect over SSH on first use; the default), ``transport``
(``auto`` | ``rpc`` | ``ssh`` | ``rest``), ``rpc_port``, ``rpc_scheme`` (``http`` |
``https``), ``ssh_port``. Anything omitted inherits ``defaults`` then built-ins.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from contextlib import suppress
from pathlib import Path
from typing import Any, Final

import keyring
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .._redact import redact_exception

KEYRING_SERVICE: Final = "switch-mcp"
LEGACY_KEYRING_SERVICE: Final = "fs-switch-mcp"  # pre-rename; read once, copied forward
LEGACY_CONFIG_DIR: Final = Path.home() / ".config" / "fs-switch-mcp"
DEFAULT_KEYRING_ACCOUNT: Final = "__default__"
_AVAILABILITY_ACCOUNT: Final = "__availability_test__"
_NAME_RE: Final = re.compile(r"^[A-Za-z0-9._\- ]+$")
TRANSPORTS: Final = ("auto", "rpc", "ssh", "rest")
SSH_ENGINES: Final = ("auto", "native", "netmiko")


class SwitchEntry(BaseModel):
    """A fully resolved switch target (password included; never serialize this)."""

    name: str = Field(min_length=1, max_length=63)
    host: str = Field(min_length=1)
    username: str = Field(min_length=1)
    password: str | None = Field(default=None, repr=False)
    platform: str = "auto"
    """A driver name/alias, ``netmiko:<type>``, or ``auto`` (detected on first use)."""
    transport: str = "auto"
    rpc_port: int | None = None
    rpc_scheme: str = "http"
    ssh_port: int = 22
    ssh_engine: str = "auto"
    """auto = our SSH code where we have a driver, Netmiko otherwise;
    native / netmiko force one (netmiko is a human opt-in)."""
    netmiko_device_type: str | None = None
    """Override the Netmiko device_type used when ssh_engine is netmiko."""

    model_config = ConfigDict(frozen=True)

    @field_validator("name")
    @classmethod
    def _v_name(cls, v: str) -> str:
        if not _NAME_RE.match(v) or v == DEFAULT_KEYRING_ACCOUNT:
            raise ValueError("Switch name: letters, digits, dot, underscore, hyphen, space only.")
        return v

    @field_validator("host")
    @classmethod
    def _v_host(cls, v: str) -> str:
        return normalize_host(v)

    @field_validator("transport")
    @classmethod
    def _v_transport(cls, v: str) -> str:
        v = v.lower()
        if v not in TRANSPORTS:
            raise ValueError(f"transport must be one of {TRANSPORTS}")
        return v

    @field_validator("ssh_engine")
    @classmethod
    def _v_engine(cls, v: str) -> str:
        v = v.lower()
        if v not in SSH_ENGINES:
            raise ValueError(f"ssh_engine must be one of {SSH_ENGINES}")
        return v

    @field_validator("rpc_scheme")
    @classmethod
    def _v_scheme(cls, v: str) -> str:
        v = v.lower()
        if v not in ("http", "https"):
            raise ValueError("rpc_scheme must be 'http' or 'https'")
        return v

    def public(self) -> dict[str, Any]:
        """Password-free view."""
        return self.model_dump(exclude={"password"})


class _FileDefaults(BaseModel):
    username: str | None = None
    password: str | None = None
    platform: str | None = None
    transport: str | None = None
    rpc_port: int | None = None
    rpc_scheme: str | None = None
    ssh_port: int | None = None
    ssh_engine: str | None = None
    netmiko_device_type: str | None = None
    model_config = ConfigDict(extra="ignore")


class _FileEntry(_FileDefaults):
    name: str
    host: str


class _PlatformCreds(BaseModel):
    """Shared login for every switch of one platform (e.g. all AOS-CX switches).
    The password lives in the keychain (account ``__platform__:<platform>``);
    ``password`` here is only the no-keychain plaintext fallback."""

    username: str | None = None
    password: str | None = None
    model_config = ConfigDict(extra="ignore")


class _FileSchema(BaseModel):
    defaults: _FileDefaults = Field(default_factory=_FileDefaults)
    platform_defaults: dict[str, _PlatformCreds] = Field(default_factory=dict)
    switches: list[_FileEntry] = Field(default_factory=list)


_entries: list[SwitchEntry] = []
_defaults: _FileDefaults = _FileDefaults()
_platform_defaults: dict[str, _PlatformCreds] = {}


def platform_account(platform: str) -> str:
    return f"__platform__:{platform}"


def _canonical(platform: str | None) -> str:
    from ..drivers.registry import (
        canonical_platform,  # local: config must not need drivers at import
    )

    raw = (platform or "auto").strip().lower()
    return canonical_platform(raw) or raw


def get_config_path() -> Path:
    raw = os.environ.get("SWITCH_SWITCHES_CONFIG", "").strip()
    return Path(raw) if raw else Path.home() / ".config" / "switch-mcp" / "switches.json"


def load_switch_config() -> None:
    """(Re)load the registry from disk + keychain. Never raises on a bad file."""
    global _entries, _defaults, _platform_defaults
    path = get_config_path()
    _migrate_legacy_dir(path)
    text: str | None = None
    with suppress(OSError):
        text = path.read_text(encoding="utf-8")
    if not text or not text.strip():
        _entries, _defaults, _platform_defaults = [], _FileDefaults(), {}
        return
    try:
        parsed = _FileSchema.model_validate(json.loads(text))
    except (json.JSONDecodeError, ValueError) as err:
        print(
            f"[switch-mcp] WARNING: could not parse {path} ({redact_exception(err)}); ignoring it.",
            file=sys.stderr,
        )
        _entries, _defaults, _platform_defaults = [], _FileDefaults(), {}
        return

    _migrate_plaintext(path, parsed)
    _defaults = parsed.defaults
    _platform_defaults = parsed.platform_defaults
    resolved: list[SwitchEntry] = []
    for fe in parsed.switches:
        # Credentials: per-switch -> per-platform shared -> global shared -> env.
        platform = _canonical(fe.platform or parsed.defaults.platform)
        pd = parsed.platform_defaults.get(platform)
        username = (
            fe.username
            or (pd.username if pd else None)
            or parsed.defaults.username
            or os.environ.get("SWITCH_USERNAME", "")
        )
        password = _resolve_password(
            fe.name,
            fe.password,
            parsed.defaults.password,
            platform=platform if pd else None,
            platform_pw=pd.password if pd else None,
        )
        if not username or not password:
            print(
                f"[switch-mcp] WARNING: switch '{fe.name}' has no username/password "
                "(per-switch, per-platform, default, or SWITCH_USERNAME/SWITCH_PASSWORD) "
                "— skipping.",
                file=sys.stderr,
            )
            continue
        try:
            resolved.append(
                SwitchEntry(
                    name=fe.name,
                    host=fe.host,
                    username=username,
                    password=password,
                    platform=fe.platform or parsed.defaults.platform or "auto",
                    transport=fe.transport or parsed.defaults.transport or "auto",
                    rpc_port=fe.rpc_port or parsed.defaults.rpc_port,
                    rpc_scheme=fe.rpc_scheme or parsed.defaults.rpc_scheme or "http",
                    ssh_port=fe.ssh_port or parsed.defaults.ssh_port or 22,
                    ssh_engine=fe.ssh_engine or parsed.defaults.ssh_engine or "auto",
                    netmiko_device_type=fe.netmiko_device_type,
                )
            )
        except ValueError as err:
            print(
                f"[switch-mcp] WARNING: switch '{fe.name}' is invalid ({redact_exception(err)}) — skipping.",
                file=sys.stderr,
            )
    _entries = resolved


def resolve_switch(name: str | None = None) -> SwitchEntry | None:
    """Named entry; else the only entry; else the FS_* env fallback; else None.

    With several switches configured a name is required — never guess.
    """
    if name is not None:
        return next((e for e in _entries if e.name == name), None)
    if len(_entries) == 1:
        return _entries[0]
    if _entries:
        return None
    host = os.environ.get("SWITCH_HOST", "").strip()
    user = os.environ.get("SWITCH_USERNAME", "").strip()
    pw = os.environ.get("SWITCH_PASSWORD", "")
    if host and user and pw:
        return SwitchEntry(
            name="env",
            host=host,
            username=user,
            password=pw,
            platform=os.environ.get("SWITCH_PLATFORM", "auto") or "auto",
            transport=os.environ.get("SWITCH_TRANSPORT", "auto") or "auto",
            rpc_port=int(os.environ["SWITCH_RPC_PORT"])
            if os.environ.get("SWITCH_RPC_PORT")
            else None,
            rpc_scheme=os.environ.get("SWITCH_RPC_SCHEME", "http") or "http",
            ssh_port=int(os.environ.get("SWITCH_SSH_PORT", "22") or 22),
            netmiko_device_type=os.environ.get("SWITCH_NETMIKO_DEVICE_TYPE") or None,
        )
    return None


def is_multi_switch() -> bool:
    return len(_entries) > 1


def list_switch_entries() -> list[dict[str, Any]]:
    return [e.public() for e in _entries]


def get_defaults() -> dict[str, Any]:
    d = _defaults.model_dump(exclude={"password"}, exclude_none=True)
    d["password_set"] = _default_password_available()
    if _platform_defaults:
        d["platform_defaults"] = {
            p: {"username": c.username, "password_set": platform_password_available(p)}
            for p, c in _platform_defaults.items()
        }
    return d


def get_platform_default(platform: str | None) -> dict[str, Any] | None:
    """Username + whether a password is stored, for the platform's shared login."""
    p = _canonical(platform)
    c = _platform_defaults.get(p)
    if c is None:
        return None
    return {"platform": p, "username": c.username, "password_set": platform_password_available(p)}


def shared_password(platform: str | None = None) -> str | None:
    """The shared password for ``platform`` (or the global default when None).
    Setup-CLI only (e.g. to probe a new switch before it is saved); never exposed
    through MCP tools."""
    if platform:
        c = _platform_defaults.get(platform)
        if keyring_available():
            with suppress(Exception):
                pw = keyring.get_password(KEYRING_SERVICE, platform_account(platform))
                if pw:
                    return pw
        return c.password if c else None
    if keyring_available():
        with suppress(Exception):
            pw = keyring.get_password(KEYRING_SERVICE, DEFAULT_KEYRING_ACCOUNT)
            if pw:
                return pw
    return _defaults.password or os.environ.get("SWITCH_PASSWORD") or None


def platform_password_available(platform: str) -> bool:
    if keyring_available():
        with suppress(Exception):
            if keyring.get_password(KEYRING_SERVICE, platform_account(platform)):
                return True
    c = _platform_defaults.get(platform)
    return bool(c and c.password)


# --- writers (used only by the setup CLI, never exposed as MCP tools) ------------


def save_switch_entry(entry: SwitchEntry) -> None:
    path = get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    parsed = _read(path)
    plaintext: str | None = None
    if entry.password:
        if keyring_available():
            keyring.set_password(KEYRING_SERVICE, entry.name, entry.password)
        else:
            print(
                f"[switch-mcp] WARNING: keychain unavailable; storing password in plaintext in {path}.",
                file=sys.stderr,
            )
            plaintext = entry.password
    pd = parsed.platform_defaults.get(_canonical(entry.platform))
    inherited = (pd.username if pd and pd.username else None) or parsed.defaults.username
    record = _FileEntry(
        name=entry.name,
        host=entry.host,
        username=entry.username if entry.username != inherited else None,
        password=plaintext,
        platform=entry.platform,
        transport=entry.transport,
        rpc_port=entry.rpc_port,
        rpc_scheme=entry.rpc_scheme if entry.rpc_scheme != "http" else None,
        ssh_port=entry.ssh_port if entry.ssh_port != 22 else None,
        ssh_engine=entry.ssh_engine if entry.ssh_engine != "auto" else None,
        netmiko_device_type=entry.netmiko_device_type,
    )
    parsed.switches = [s for s in parsed.switches if s.name != entry.name] + [record]
    _write(path, parsed)
    load_switch_config()


def save_defaults(
    *,
    username: str | None = None,
    password: str | None = None,
    platform: str | None = None,
    transport: str | None = None,
) -> None:
    path = get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    parsed = _read(path)
    if username is not None:
        parsed.defaults.username = username.strip() or None
    if platform is not None:
        parsed.defaults.platform = platform
    if transport is not None:
        parsed.defaults.transport = transport
    if password is not None:
        if keyring_available():
            keyring.set_password(KEYRING_SERVICE, DEFAULT_KEYRING_ACCOUNT, password)
            parsed.defaults.password = None
        else:
            parsed.defaults.password = password
    _write(path, parsed)
    load_switch_config()


def save_platform_defaults(
    platform: str, *, username: str | None = None, password: str | None = None
) -> str:
    """Set the shared login for every switch of ``platform``. Returns the canonical name."""
    p = _canonical(platform)
    path = get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    parsed = _read(path)
    creds = parsed.platform_defaults.get(p) or _PlatformCreds()
    if username is not None:
        creds.username = username.strip() or None
    if password is not None:
        if keyring_available():
            keyring.set_password(KEYRING_SERVICE, platform_account(p), password)
            creds.password = None
        else:
            print(
                f"[switch-mcp] WARNING: keychain unavailable; storing password in plaintext in {path}.",
                file=sys.stderr,
            )
            creds.password = password
    parsed.platform_defaults[p] = creds
    _write(path, parsed)
    load_switch_config()
    return p


def remove_switch_entry(name: str) -> bool:
    path = get_config_path()
    parsed = _read(path)
    before = len(parsed.switches)
    parsed.switches = [s for s in parsed.switches if s.name != name]
    removed = len(parsed.switches) != before
    if removed:
        _write(path, parsed)
    if keyring_available():
        with suppress(Exception):
            keyring.delete_password(KEYRING_SERVICE, name)
    load_switch_config()
    return removed


# --- internals -------------------------------------------------------------------


def normalize_host(host: str) -> str:
    h = re.sub(r"^https?://", "", host.strip(), flags=re.IGNORECASE).rstrip("/")
    if not h or any(c.isspace() for c in h) or "/" in h or "@" in h:
        raise ValueError(f"Invalid host '{host}'")
    return h


def keyring_available() -> bool:
    try:
        keyring.get_password(KEYRING_SERVICE, _AVAILABILITY_ACCOUNT)
        return True
    except Exception:
        return False


def _resolve_password(
    name: str,
    entry_pw: str | None,
    default_pw: str | None,
    *,
    platform: str | None = None,
    platform_pw: str | None = None,
) -> str | None:
    """Per-switch -> per-platform shared -> global shared -> SWITCH_PASSWORD."""
    keychain = keyring_available()

    def lookup(account: str, *, legacy: bool) -> str | None:
        if not keychain:
            return None
        with suppress(Exception):
            pw = keyring.get_password(KEYRING_SERVICE, account)
            if not pw and legacy:
                pw = _legacy_password(account)
            return pw or None
        return None

    return (
        lookup(name, legacy=True)
        or entry_pw
        or (lookup(platform_account(platform), legacy=False) if platform else None)
        or platform_pw
        or lookup(DEFAULT_KEYRING_ACCOUNT, legacy=True)
        or default_pw
        or os.environ.get("SWITCH_PASSWORD")
        or None
    )


def _legacy_password(account: str) -> str | None:
    """Copy a password stored under the pre-rename keychain service forward."""
    pw = keyring.get_password(LEGACY_KEYRING_SERVICE, account)
    if pw:
        keyring.set_password(KEYRING_SERVICE, account, pw)
        print(
            f"[switch-mcp] Copied keychain entry '{account}' from {LEGACY_KEYRING_SERVICE}",
            file=sys.stderr,
        )
    return pw


def _migrate_legacy_dir(path: Path) -> None:
    """First run after the rename: copy switches.json / known_hosts from
    ~/.config/fs-switch-mcp when the new location has none (old files are kept)."""
    if os.environ.get("SWITCH_SWITCHES_CONFIG", "").strip() or path.exists():
        return
    old = LEGACY_CONFIG_DIR / "switches.json"
    if not old.exists():
        return
    with suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        for fname in ("switches.json", "known_hosts"):
            src = LEGACY_CONFIG_DIR / fname
            dst = path.parent / fname
            if src.exists() and not dst.exists():
                shutil.copy2(src, dst)
        print(
            f"[switch-mcp] Copied config from {LEGACY_CONFIG_DIR} to {path.parent}", file=sys.stderr
        )


def _default_password_available() -> bool:
    if keyring_available():
        with suppress(Exception):
            if keyring.get_password(KEYRING_SERVICE, DEFAULT_KEYRING_ACCOUNT) or _legacy_password(
                DEFAULT_KEYRING_ACCOUNT
            ):
                return True
    return bool(_defaults.password or os.environ.get("SWITCH_PASSWORD"))


def _migrate_plaintext(path: Path, parsed: _FileSchema) -> None:
    pending = [s for s in parsed.switches if s.password]
    plat = {p: c for p, c in parsed.platform_defaults.items() if c.password}
    if not (pending or plat or parsed.defaults.password) or not keyring_available():
        return
    try:
        for s in pending:
            keyring.set_password(KEYRING_SERVICE, s.name, s.password or "")
        for p, c in plat.items():
            keyring.set_password(KEYRING_SERVICE, platform_account(p), c.password or "")
        if parsed.defaults.password:
            keyring.set_password(KEYRING_SERVICE, DEFAULT_KEYRING_ACCOUNT, parsed.defaults.password)
        count = len(pending) + len(plat) + (1 if parsed.defaults.password else 0)
        for s in parsed.switches:
            s.password = None
        for c in parsed.platform_defaults.values():
            c.password = None
        parsed.defaults.password = None
        _write(path, parsed)
        print(f"[switch-mcp] Migrated {count} password(s) to the system keychain", file=sys.stderr)
    except Exception as err:
        print(
            f"[switch-mcp] WARNING: keychain migration failed ({redact_exception(err)}).",
            file=sys.stderr,
        )


def _read(path: Path) -> _FileSchema:
    with suppress(OSError, json.JSONDecodeError, ValueError):
        return _FileSchema.model_validate(json.loads(path.read_text(encoding="utf-8")))
    return _FileSchema()


def _write(path: Path, schema: _FileSchema) -> None:
    data: dict[str, Any] = {}
    defaults = schema.defaults.model_dump(exclude_none=True)
    if defaults:
        data["defaults"] = defaults
    if schema.platform_defaults:
        data["platform_defaults"] = {
            p: c.model_dump(exclude_none=True) for p, c in schema.platform_defaults.items()
        }
    data["switches"] = [s.model_dump(exclude_none=True) for s in schema.switches]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    with suppress(OSError):
        os.chmod(path, 0o600)


__all__ = [
    "KEYRING_SERVICE",
    "SSH_ENGINES",
    "TRANSPORTS",
    "SwitchEntry",
    "get_config_path",
    "get_defaults",
    "get_platform_default",
    "is_multi_switch",
    "keyring_available",
    "list_switch_entries",
    "load_switch_config",
    "normalize_host",
    "remove_switch_entry",
    "resolve_switch",
    "save_defaults",
    "save_platform_defaults",
    "save_switch_entry",
    "shared_password",
]
