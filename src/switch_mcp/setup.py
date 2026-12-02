"""``node804-switch-setup`` — operator-run CLI to manage switches.json + keychain.

    node804-switch-setup add core-a 10.0.0.10 --platform s5850c-12xms2c --username mcp
    node804-switch-setup defaults --username mcp --password      # prompts
    node804-switch-setup defaults --for-platform aoscx --username cxro --password
    node804-switch-setup list
    node804-switch-setup test core-a
    node804-switch-setup remove core-a
    node804-switch-setup platforms

Passwords are always prompted (never taken from argv, which lands in shell
history and process listings) and stored in the OS keychain.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import re
import sys

from node804_mcp_toolkit import resolve_tls_config

from .config.switches import (
    SSH_ENGINES,
    TRANSPORTS,
    SwitchEntry,
    get_config_path,
    get_defaults,
    get_platform_default,
    list_switch_entries,
    load_switch_config,
    remove_switch_entry,
    resolve_switch,
    save_defaults,
    save_platform_defaults,
    save_switch_entry,
    shared_password,
)
from .drivers import base as caps
from .drivers import canonical_platform, list_drivers
from .drivers.registry import list_netmiko_types
from .session import get_session
from .transports.base import TransportError


def _detect(host: str, port: int, logins: list[tuple[str, str]]) -> tuple[str | None, str]:
    """Netmiko SSHDetect with each candidate login until one authenticates.
    Returns (best device_type or None, message)."""
    from netmiko import SSHDetect
    from netmiko.exceptions import NetmikoAuthenticationException

    last = "no login to try"
    for username, password in logins:
        try:
            guesser = SSHDetect(
                device_type="autodetect",
                host=host,
                port=port,
                username=username,
                password=password,
                use_keys=False,
                allow_agent=False,
            )
        except NetmikoAuthenticationException:
            last = f"login as '{username}' failed"
            continue
        except Exception as err:
            return None, f"could not connect: {type(err).__name__}"
        try:
            best = guesser.autodetect()
            matches = ", ".join(
                f"{dt} ({score})" for dt, score in guesser.potential_matches.items()
            )
            note = f"logged in as '{username}'; Netmiko candidates: {matches or 'none'}"
            if not best:
                # Netmiko has no signature for some OSes we support (its FSOS check
                # misses the S5850C); try ours on the same session.
                best = _our_signature(guesser)
                if best:
                    note += f"; matched our own signature for '{best}'"
        finally:
            with contextlib.suppress(Exception):
                guesser.connection.disconnect()
        return best, note
    return None, last


# 'show version' banners of OSes we have drivers for, mapped to a Netmiko name
# that resolves to that driver. Used only when Netmiko's own detection finds nothing.
_OUR_SIGNATURES: tuple[tuple[str, str], ...] = (
    # FSOS 3.0 "Fiberstore Software,", 3.3 "FSOS Software,", older "FS Software,"
    (r"(?im)^\s*(FS|FSOS|Fiberstore) Software,", "fiberstore_fsosv2"),
    (r"(?im)ArubaOS-CX|\bAOS-CX\b", "aruba_aoscx"),
    (r"(?im)Image stamp:.*\n.*\n\s*[A-Z]{1,2}\.1[56]\.\d\d", "hp_procurve"),
)


def _our_signature(guesser: object) -> str | None:
    # SSHDetect closes its session when autodetect() finishes; its own command
    # wrapper reopens it (the session's send_command would hit a closed socket).
    try:
        text = str(guesser._send_command_wrapper("show version"))  # type: ignore[attr-defined]
    except Exception:
        return None
    for pattern, device_type in _OUR_SIGNATURES:
        if re.search(pattern, text):
            return device_type
    return None


def _candidate_logins(username: str | None, password: str | None) -> list[tuple[str, str]]:
    """The typed login, else the global default and every per-platform login."""
    if username and password:
        return [(username, password)]
    defaults = get_defaults()
    out: list[tuple[str, str]] = []
    pw = shared_password(None)
    if (username or defaults.get("username")) and pw:
        out.append((username or defaults["username"], pw))
    for plat, creds in (defaults.get("platform_defaults") or {}).items():
        ppw = shared_password(plat)
        if creds.get("username") and ppw:
            out.append((username or creds["username"], ppw))
    return out


def _resolve_platform(a: argparse.Namespace) -> str | None:
    """--platform as given, or auto-detected: our driver if we have one for the
    detected OS, Netmiko's generic CLI-only platform otherwise."""
    if str(a.platform).lower() != "auto":
        platform = canonical_platform(a.platform)
        if platform is None:
            print(f"Unknown platform '{a.platform}'. See: node804-switch-setup platforms")
        return platform
    typed_pw = ""
    if a.username:
        typed_pw = getpass.getpass(f"Password to probe {a.host} (blank = try saved logins): ")
    best, note = _detect(a.host, a.ssh_port, _candidate_logins(a.username, typed_pw or None))
    print(f"Auto-detect: {note}")
    if not best:
        print("Could not identify the switch OS. Pass --platform (see: platforms).")
        return None
    platform = canonical_platform(best)
    kind = "Netmiko generic, CLI only" if str(platform).startswith("netmiko:") else "our driver"
    print(f"Detected Netmiko type '{best}' -> platform '{platform}' ({kind}).")
    return platform


def _cmd_add(a: argparse.Namespace) -> int:
    platform = _resolve_platform(a)
    if platform is None:
        return 2
    if a.netmiko_type and a.netmiko_type not in list_netmiko_types():
        print(f"Unknown Netmiko device type '{a.netmiko_type}'. See: platforms --netmiko")
        return 2
    defaults = get_defaults()
    pd = get_platform_default(platform) or {}
    username = a.username or pd.get("username") or defaults.get("username")
    if not username:
        print("No --username given and no default username set.")
        return 2
    # Prompt unless a shared password applies: the platform's if it has one,
    # else the global default (only when the username is the inherited one).
    shared_pw = (
        pd.get("password_set")
        if pd
        else defaults.get("password_set") and username == defaults.get("username")
    )
    if pd:
        print(f"Using the shared {pd['platform']} login ({pd['username']}) unless overridden.")
    password: str | None = None
    if a.password or not shared_pw:
        password = getpass.getpass(f"Password for {username}@{a.host} (blank = use default): ")
        password = password or None
    entry = SwitchEntry(
        name=a.name,
        host=a.host,
        username=username,
        password=password,
        platform=platform,
        transport=a.transport,
        rpc_port=a.rpc_port,
        rpc_scheme=a.rpc_scheme,
        ssh_port=a.ssh_port,
        ssh_engine=a.ssh_engine,
        netmiko_device_type=a.netmiko_type,
    )
    save_switch_entry(entry)
    print(f"Saved '{a.name}' ({platform}) to {get_config_path()}")
    return 0


def _cmd_detect(a: argparse.Namespace) -> int:
    """Read-only: what OS does an already-added switch look like, and which
    platform would we pick for it? Changes nothing."""
    entry = resolve_switch(a.name)
    if entry is None or not entry.password:
        print("Switch not found / not resolvable (missing username or password?).")
        return 1
    best, note = _detect(entry.host, entry.ssh_port, [(entry.username, entry.password)])
    print(f"{entry.name}: {note}")
    if not best:
        return 1
    suggested = canonical_platform(best)
    current = canonical_platform(entry.platform)
    same = "matches" if suggested == current else "DIFFERS from"
    print(f"Detected '{best}' -> '{suggested}', which {same} the configured '{current}'.")
    return 0


def _cmd_defaults(a: argparse.Namespace) -> int:
    if a.for_platform:
        if canonical_platform(a.for_platform) is None:
            print(f"Unknown platform '{a.for_platform}'. See: node804-switch-setup platforms")
            return 2
        if not a.username and not a.password:
            print("Give --username and/or --password for the platform login.")
            return 2
        password = (
            getpass.getpass(f"Shared password for {a.for_platform} switches: ")
            if a.password
            else None
        )
        p = save_platform_defaults(a.for_platform, username=a.username, password=password)
        print(f"Saved the shared login for platform '{p}'.")
        print(json.dumps(get_defaults(), indent=2))
        return 0
    password = getpass.getpass("Shared default password: ") if a.password else None
    save_defaults(
        username=a.username, password=password, platform=a.platform, transport=a.transport
    )
    print(json.dumps(get_defaults(), indent=2))
    return 0


def _cmd_list(_a: argparse.Namespace) -> int:
    print(
        json.dumps(
            {
                "config": str(get_config_path()),
                "defaults": get_defaults(),
                "switches": list_switch_entries(),
            },
            indent=2,
        )
    )
    return 0


def _cmd_remove(a: argparse.Namespace) -> int:
    ok = remove_switch_entry(a.name)
    print("Removed." if ok else f"No switch named '{a.name}'.")
    return 0 if ok else 1


def _cmd_platforms(a: argparse.Namespace) -> int:
    if a.netmiko:
        print("\n".join(list_netmiko_types()))
        return 0
    print(json.dumps([d.describe() for d in list_drivers()], indent=2))
    print(
        f"\nPlus {len(list_netmiko_types())} Netmiko device types as CLI-only platforms: "
        "--platform netmiko:<type> (or the bare Netmiko name when we have no driver). "
        "List them with: platforms --netmiko"
    )
    return 0


def _cmd_test(a: argparse.Namespace) -> int:
    if resolve_switch(a.name) is None:
        print("Switch not found / not resolvable (missing username or password?).")
        return 1
    session = get_session(a.name, resolve_tls_config(dict(os.environ), prefix="SWITCH"))
    cap = session.driver.capability(caps.VERSION)
    assert cap is not None
    try:
        results = session.transport.run(cap.build({}))
    except TransportError as err:
        print(f"FAILED: {err.message}")
        return 1
    ident = session.driver.identity(results)
    print(f"OK via {session.transport_in_use}: {ident}")
    if a.show_raw:
        print(results[0].output)
    return 0


def main(argv: list[str] | None = None) -> int:
    load_switch_config()
    p = argparse.ArgumentParser(
        prog="node804-switch-setup",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    add = sub.add_parser("add", help="Add or update a switch")
    add.add_argument("name")
    add.add_argument("host")
    add.add_argument(
        "--platform",
        default="fsos",
        help="Driver name/alias (e.g. s5850c-12xms2c), a Netmiko device type "
        "(netmiko:cisco_ios), or 'auto' to detect",
    )
    add.add_argument("--username")
    add.add_argument("--password", action="store_true", help="Prompt for a per-switch password")
    add.add_argument("--transport", choices=TRANSPORTS, default="auto")
    add.add_argument("--rpc-port", type=int)
    add.add_argument("--rpc-scheme", choices=("http", "https"), default="http")
    add.add_argument("--ssh-port", type=int, default=22)
    add.add_argument(
        "--ssh-engine",
        choices=SSH_ENGINES,
        default="auto",
        help="SSH stack: auto (ours where we have a driver, Netmiko otherwise), native, netmiko",
    )
    add.add_argument(
        "--netmiko-type",
        metavar="DEVICE_TYPE",
        help="Netmiko device_type to use with --ssh-engine netmiko (overrides the driver's)",
    )
    add.set_defaults(fn=_cmd_add)

    det = sub.add_parser(
        "detect", help="Read-only: identify an added switch's OS and the platform we'd use"
    )
    det.add_argument("name")
    det.set_defaults(fn=_cmd_detect)

    d = sub.add_parser(
        "defaults",
        help="Set shared defaults (or, with --for-platform, the shared login of one platform)",
    )
    d.add_argument("--username")
    d.add_argument("--password", action="store_true", help="Prompt for the shared password")
    d.add_argument(
        "--for-platform",
        metavar="PLATFORM",
        help="Set the shared login for every switch of this platform (e.g. aoscx)",
    )
    d.add_argument("--platform", help="Default platform for switches added without --platform")
    d.add_argument("--transport", choices=TRANSPORTS)
    d.set_defaults(fn=_cmd_defaults)

    sub.add_parser("list", help="Show configured switches").set_defaults(fn=_cmd_list)
    pl = sub.add_parser("platforms", help="Show our drivers (and the Netmiko fallback)")
    pl.add_argument("--netmiko", action="store_true", help="List every Netmiko device type")
    pl.set_defaults(fn=_cmd_platforms)

    r = sub.add_parser("remove", help="Remove a switch")
    r.add_argument("name")
    r.set_defaults(fn=_cmd_remove)

    t = sub.add_parser("test", help="Live connectivity test (also records the SSH host key)")
    t.add_argument("name", nargs="?")
    t.add_argument("--show-raw", action="store_true")
    t.set_defaults(fn=_cmd_test)

    args = p.parse_args(argv)
    try:
        return int(args.fn(args))
    except ValueError as err:
        print(f"Error: {err}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
