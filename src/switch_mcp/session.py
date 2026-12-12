"""Glue: a configured switch entry + its driver -> a ready transport.

Transports are cached per switch so the ``auto`` transport only probes once.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass

from node804_mcp_toolkit import TlsConfig

from .config.switches import SSH_ENGINES, SwitchEntry, is_multi_switch, resolve_switch
from .drivers import SwitchDriver, get_driver
from .drivers.registry import AUTO_PLATFORM, canonical_platform, is_generic
from .transports import AutoTransport, RestTransport, RpcTransport, SshTransport, Transport
from .transports.netmiko_ssh import NetmikoTransport


@dataclass
class SwitchSession:
    entry: SwitchEntry
    driver: SwitchDriver
    transport: Transport

    @property
    def transport_in_use(self) -> str:
        if isinstance(self.transport, AutoTransport):
            return self.transport.active_name or "auto (not yet probed)"
        if isinstance(self.transport, RestTransport) and self.transport.cli is not None:
            return f"rest (+{self.transport.cli.name} for CLI)"
        return self.transport.name


class ResolveError(Exception):
    pass


_cache: dict[str, tuple[SwitchEntry, SwitchSession]] = {}
_lock = threading.Lock()
_detected: dict[tuple[str, str, int], str] = {}
"""(switch name, host, ssh port) -> platform detected for an ``auto`` entry."""
_detect_lock = threading.Lock()


def detected_platform(entry: SwitchEntry) -> str | None:
    """The platform detected for an ``auto`` switch, if it has been used yet."""
    return _detected.get((entry.name, entry.host, entry.ssh_port))


def _resolve_auto(entry: SwitchEntry) -> SwitchDriver:
    """Detect an ``auto`` switch's OS once (one SSH login) and cache the result
    for the life of the server. Never guesses: a failed detection is an error."""
    from .detect import detect_device_type

    key = (entry.name, entry.host, entry.ssh_port)
    with _detect_lock:
        platform = _detected.get(key)
        if platform is None:
            best, note = detect_device_type(
                entry.host, entry.ssh_port, [(entry.username, entry.password or "")]
            )
            platform = canonical_platform(best) if best else None
            if platform is None or platform == AUTO_PLATFORM:
                raise ResolveError(
                    f"Switch '{entry.name}' has platform 'auto' and its OS could not be "
                    f"detected ({note}). Set its platform (node804-switch-setup add "
                    f"{entry.name} {entry.host} --platform <name>; see list_platforms)."
                )
            _detected[key] = platform
    driver = get_driver(platform)
    assert driver is not None
    return driver


def _timeout() -> float:
    try:
        return float(os.environ.get("SWITCH_API_TIMEOUT", "30"))
    except ValueError:
        return 30.0


def resolve_ssh_engine(entry: SwitchEntry, driver: SwitchDriver) -> tuple[str, str | None]:
    """Which SSH stack talks to this switch: ``("native", None)`` or
    ``("netmiko", device_type)``.

    Switches without one of our drivers always use Netmiko. Otherwise our own
    SSH code is used unless a human opts in to Netmiko, per switch
    (``ssh_engine: netmiko``) or globally (``SWITCH_SSH_ENGINE=netmiko``); a
    per-switch ``native`` also overrides the env var.
    """
    if is_generic(driver):
        return "netmiko", driver.netmiko_device_type
    choice = entry.ssh_engine
    if choice == "auto":
        env = os.environ.get("SWITCH_SSH_ENGINE", "auto").strip().lower() or "auto"
        if env not in SSH_ENGINES:
            raise ResolveError(f"SWITCH_SSH_ENGINE must be one of {SSH_ENGINES}, not '{env}'.")
        choice = env
    if choice != "netmiko":
        return "native", None
    device_type = entry.netmiko_device_type or driver.netmiko_device_type
    if not device_type:
        raise ResolveError(
            f"Switch '{entry.name}' is set to use Netmiko but platform '{driver.platform}' has "
            "no Netmiko device type; set netmiko_device_type for it."
        )
    return "netmiko", device_type


def build_transport(entry: SwitchEntry, driver: SwitchDriver, tls: TlsConfig) -> Transport:
    assert entry.password is not None
    supported = driver.supported_transports

    def rpc() -> Transport:
        return RpcTransport(
            entry.host,
            entry.username,
            entry.password or "",
            port=entry.rpc_port,
            scheme=entry.rpc_scheme,
            tls=tls,
            timeout=_timeout(),
        )

    engine, device_type = resolve_ssh_engine(entry, driver)

    def ssh() -> Transport:
        if engine == "netmiko" and device_type:
            return NetmikoTransport(
                entry.host,
                entry.username,
                entry.password or "",
                device_type=device_type,
                port=entry.ssh_port,
                timeout=_timeout(),
                error_re=None if is_generic(driver) else driver.cli_profile.error_re,
            )
        return SshTransport(
            entry.host,
            entry.username,
            entry.password or "",
            profile=driver.cli_profile,
            port=entry.ssh_port,
            timeout=_timeout(),
        )

    def rest() -> Transport:
        # REST answers the structured capabilities; CLI commands (run_show_command,
        # running-config) go over SSH inside the same transport.
        return RestTransport(
            entry.host,
            entry.username,
            entry.password or "",
            tls=tls,
            timeout=_timeout(),
            cli=ssh() if "ssh" in supported else None,
        )

    factories = {"rpc": rpc, "ssh": ssh, "rest": rest}
    if entry.transport != "auto":
        if entry.transport not in supported:
            raise ResolveError(
                f"Platform '{driver.platform}' does not support transport '{entry.transport}' "
                f"(supported: {', '.join(supported)})."
            )
        return factories[entry.transport]()
    order = [driver.default_transport] + [t for t in supported if t != driver.default_transport]
    if order[0] == "rest":
        return rest()  # already carries SSH for CLI; REST paths can't fall back to SSH
    if len(order) == 1:
        return factories[order[0]]()
    return AutoTransport(factories[order[0]](), factories[order[1]]())


def get_session(name: str | None, tls: TlsConfig) -> SwitchSession:
    entry = resolve_switch(name)
    if entry is None:
        if name is not None:
            raise ResolveError(f"No switch named '{name}' is configured. Use list_switches.")
        if is_multi_switch():
            raise ResolveError(
                "Multiple switches are configured — pass 'switch' (see list_switches)."
            )
        raise ResolveError(
            "No switch configured. Run 'node804-switch-setup add' or set "
            "SWITCH_HOST / SWITCH_USERNAME / SWITCH_PASSWORD."
        )
    if canonical_platform(entry.platform) == AUTO_PLATFORM:
        driver: SwitchDriver | None = _resolve_auto(entry)
    else:
        driver = get_driver(entry.platform)
    if driver is None:
        raise ResolveError(
            f"Switch '{entry.name}' has unknown platform '{entry.platform}'. "
            "Use list_platforms to see supported drivers."
        )
    with _lock:
        cached = _cache.get(entry.name)
        if cached is not None and cached[0] == entry:
            return cached[1]
        if cached is not None:
            cached[1].transport.close()
        session = SwitchSession(entry, driver, build_transport(entry, driver, tls))
        _cache[entry.name] = (entry, session)
        return session


def reset_sessions() -> None:
    with _lock:
        for _, s in _cache.values():
            s.transport.close()
        _cache.clear()
    with _detect_lock:
        _detected.clear()


__all__ = [
    "ResolveError",
    "SwitchSession",
    "build_transport",
    "detected_platform",
    "get_session",
    "reset_sessions",
    "resolve_ssh_engine",
]
