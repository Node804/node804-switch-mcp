"""Token-efficient composite diagnostics.

Each tool runs several capabilities in ONE transport call per switch (one SSH
login or one RPC POST), does all parsing and correlation server-side, and
returns a small answer instead of raw tables. They are built purely on
standard capabilities + :mod:`switch_mcp.analysis`, so they work for any
driver that implements those capabilities.

Per-switch: get_health_summary, find_problem_ports, get_port_report.
Fleet-wide (all configured switches, concurrently): find_host,
get_fleet_summary, get_topology.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Final, Literal

from node804_mcp_toolkit import Mode, Pagination
from pydantic import Field

from .. import analysis as an
from ..config.switches import list_switch_entries
from ..drivers import base as caps
from ..session import SwitchSession
from ..trends import ENV_HISTORY
from ._common import CapError, SwitchParam, ToolContext, run_batch

MAX_PARALLEL: Final = 6


def _ok(value: Any) -> bool:
    return not isinstance(value, CapError)


def _list(value: Any) -> list[dict[str, Any]]:
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) and not isinstance(value, CapError) else {}


def _errors(batch: dict[str, Any]) -> dict[str, str]:
    return {k: v["error"] for k, v in batch.items() if isinstance(v, CapError)}


def _ip_only(value: str | None) -> str | None:
    return value.split("/")[0].strip() if value else None


def _configured_names() -> list[str | None]:
    names = [str(e["name"]) for e in list_switch_entries()]
    return list(names) if names else [None]  # None = SWITCH_HOST env fallback


async def _for_switches[T](
    names: list[str | None], fn: Callable[[str | None], Awaitable[T]]
) -> list[T]:
    sem = asyncio.Semaphore(MAX_PARALLEL)

    async def one(name: str | None) -> T:
        async with sem:
            return await fn(name)

    return await asyncio.gather(*(one(n) for n in names))


def _port_issues(
    session: SwitchSession,
    details: list[dict[str, Any]],
    lldp: list[dict[str, Any]],
    optics: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Assess every port, recording counters for next-call deltas."""
    # Only network devices (they advertise an IP): server NICs announce adapter model
    # strings, which a port description would never be expected to match.
    lldp_by_port = {r.get("local_port"): r for r in lldp if _is_netdev(r)}
    optic_by_port = {r.get("interface"): r for r in optics}
    out: list[dict[str, Any]] = []
    for d in details:
        name = d.get("name")
        if not name:
            continue
        counters = d.get("std_counters") or {}
        deltas = an.HISTORY.record(session.entry.name, name, counters) if counters else None
        issues = an.assess_port(
            d, lldp=lldp_by_port.get(name), optic=optic_by_port.get(name), deltas=deltas
        )
        if issues:
            out.append(
                {
                    "port": name,
                    "up": d.get("up"),
                    "description": d.get("description"),
                    "severity": an.worst(issues),
                    "issues": issues,
                    "_has_delta": deltas is not None,
                }
            )
    out.sort(key=lambda p: (-an.SEVERITY_RANK[p["severity"]], p["port"]))
    return out


def register_diagnostic_tools(ctx: ToolContext) -> None:
    gate, mcp = ctx.gate, ctx.mcp

    # ------------------------------------------------------------------ per switch

    @gate.tool(mcp, required=Mode.READ)
    async def get_health_summary(switch: SwitchParam = None) -> dict[str, Any]:
        """ONE-CALL health check — call this first for "is the switch OK?".

        Rolls up environment (fans/PSU/temps), uptime, port up/down counts, ports
        with error/discard counters or recent flaps, degraded LAGs, optic DDM
        alarms, NTP sync, and warning/error counts from the log buffer into an
        overall ``status`` (ok / warning / critical) plus a short ``issues`` list.
        One login, a few hundred tokens. Repeat calls show counter *deltas*.
        """
        session = ctx.session(switch)
        if isinstance(session, dict):
            return session
        b = await run_batch(
            session,
            {
                "version": (caps.VERSION, {}),
                "env": (caps.ENVIRONMENT, {}),
                "status": (caps.INTERFACES, {}),
                "detail": (caps.INTERFACES_DETAIL, {}),
                "lags": (caps.PORT_CHANNELS, {}),
                "optics": (caps.TRANSCEIVERS, {}),
                "lldp": (caps.LLDP_NEIGHBORS, {}),
                "ntp": (caps.NTP, {}),
                "logs": (caps.LOGS, {"lines": 200}),
            },
        )
        if isinstance(b, CapError):
            return {"switch": session.entry.name, "status": "unreachable", **b}

        version, env = _dict(b.get("version")), _dict(b.get("env"))
        status_rows = _list(b.get("status"))
        ports = _port_issues(
            session, _list(b.get("detail")), _list(b.get("lldp")), _list(b.get("optics"))
        )
        issues: list[str] = []
        level = 0

        def flag(sev: str, text: str) -> None:
            nonlocal level
            level = max(level, an.SEVERITY_RANK[sev])
            issues.append(f"[{sev}] {text}")

        env_out: dict[str, Any] = {}
        if env:
            env_out = {"healthy": env.get("healthy"), "alerts": env.get("alerts", [])}
            ENV_HISTORY.record(session.entry.name, env)
            trend = ENV_HISTORY.trend(session.entry.name)
            if trend.get("fan_pct"):
                env_out["fan_pct"] = trend["fan_pct"]["now"]
            head = an.temperature_headroom(env)
            if head:
                hot = _trend_for(trend, head["sensor"])
                for k in ("change_1h_c", "rate_c_per_h", "hours_to_alarm"):
                    if k in hot:
                        head[k] = hot[k]
                env_out["closest_to_alarm"] = head
                env_out["trend_samples"] = trend.get("samples", 0)
                if hot.get("hours_to_alarm") is not None and hot["hours_to_alarm"] < 24:
                    flag(
                        "warning",
                        f"{head['sensor']} rising {hot['rate_c_per_h']:g}C/h — about "
                        f"{hot['hours_to_alarm']:g}h to its {head['alarm_c']:g}C alarm at this rate",
                    )
                if head["margin_c"] < 5:
                    flag(
                        "warning",
                        f"temperature {head['temperature_c']:g}C on {head['sensor']} is within "
                        f"{head['margin_c']:g}C of its {head['alarm_c']:g}C alarm",
                    )
            for alert in env.get("alerts", []):
                flag("critical", f"environment: {alert}")

        admin_down = sum(1 for r in status_rows if "admin" in str(r.get("status", "")).lower())
        up = sum(1 for r in status_rows if str(r.get("status", "")).lower() == "up")
        port_summary = {
            "total": len(status_rows),
            "up": up,
            "down": len(status_rows) - up - admin_down,
            "admin_down": admin_down,
            "with_issues": {
                s: sum(1 for p in ports if p["severity"] == s)
                for s in ("critical", "warning", "info")
            },
        }
        for p in ports:
            if p["severity"] in ("critical", "warning"):
                top = p["issues"][0]
                flag(p["severity"], f"{p['port']}: {top['detail']}")

        lag_out: dict[str, Any] = {}
        if _ok(b.get("lags")):
            lags = _list(b.get("lags"))
            degraded = [
                f"{g['name']}: {g.get('bundled_count', 0)}/{len(g.get('members', []))} bundled"
                for g in lags
                if g.get("members") and g.get("bundled_count", 0) < len(g["members"])
            ]
            lag_out = {"count": len(lags), "degraded": degraded}
            for d in degraded:
                flag("warning", f"LAG {d}")

        optics = _list(b.get("optics"))
        optic_out = {
            "count": len(optics),
            "with_alarms": [o["interface"] for o in optics if o.get("alarms")],
        }

        ntp_out: dict[str, Any] = {}
        if _ok(b.get("ntp")) and isinstance(b.get("ntp"), str):
            ntp_out = an.ntp_state(b["ntp"])
            if not ntp_out.get("synced"):
                flag("warning", "NTP is not synchronised")

        log_out: dict[str, Any] = {}
        if _ok(b.get("logs")) and isinstance(b.get("logs"), str):
            log_out = an.summarize_logs(b["logs"], ignore=session.driver.self_noise_log_re)
            sev = log_out["by_severity"]
            serious = sum(sev.get(k, 0) for k in ("emerg", "alert", "crit", "err"))
            if serious:
                flag("warning", f"{serious} error-or-worse messages in the last 200 log lines")

        out: dict[str, Any] = {
            "switch": session.entry.name,
            "status": {0: "ok", 1: "ok", 2: "warning", 3: "critical"}[level],
            "model": version.get("model"),
            "software_version": version.get("software_version"),
            "uptime": version.get("uptime"),
            "issues": issues[:12],
            "environment": env_out,
            "ports": port_summary,
            "lags": lag_out,
            "optics": optic_out,
            "ntp": ntp_out,
            "logs": log_out,
        }
        if len(issues) > 12:
            out["issues_truncated"] = len(issues) - 12
        recheck = sorted(
            {p["port"] for p in ports for i in p["issues"] if i.get("recheck")}, key=_port_key
        )
        if recheck:
            out["counters_to_recheck"] = recheck
            out["note"] = (
                "These ports have high lifetime error/discard counters; growth unknown from one "
                "sample. find_problem_ports re-samples and reports which are still increasing."
            )
        errs = _errors(b)
        if errs:
            out["unavailable"] = errs
        return out

    @gate.tool(mcp, required=Mode.READ)
    async def find_problem_ports(
        switch: SwitchParam = None,
        min_severity: Annotated[
            Literal["info", "warning", "critical"],
            Field(default="warning", description="Lowest severity to include."),
        ] = "warning",
        pagination: Pagination = Pagination(limit=50),
        sample_seconds: Annotated[
            int,
            Field(
                default=10,
                ge=0,
                le=120,
                description=(
                    "When there is no earlier sample for this switch, take a second one after "
                    "this many seconds so counter GROWTH (not lifetime totals) drives severity. "
                    "0 = single sample."
                ),
            ),
        ] = 10,
    ) -> dict[str, Any]:
        """Ports that need attention, worst first: CRC/input/output errors, discards,
        giants/runts, half duplex, speed below the port's capability, recent link
        flaps (24h), optic DDM warnings/alarms, and descriptions that disagree with
        the LLDP neighbor. Repeat calls report counter deltas, so you can tell a
        growing problem from an old one. ``min_severity='info'`` shows everything.
        """
        session = ctx.session(switch)
        if isinstance(session, dict):
            return session
        b = await run_batch(
            session,
            {
                "detail": (caps.INTERFACES_DETAIL, {}),
                "lldp": (caps.LLDP_NEIGHBORS, {}),
                "optics": (caps.TRANSCEIVERS, {}),
            },
        )
        if isinstance(b, CapError):
            return dict(b)
        if not _ok(b.get("detail")):
            return {"error": b["detail"]["error"], "switch": session.entry.name}
        details = _list(b["detail"])
        sampled = None
        if sample_seconds and not an.HISTORY.has_switch(session.entry.name):
            # Prime the history, wait, re-read counters: one extra login.
            _port_issues(session, details, [], [])
            await asyncio.sleep(sample_seconds)
            b2 = await run_batch(session, {"detail": (caps.INTERFACES_DETAIL, {})})
            if not isinstance(b2, CapError) and _ok(b2.get("detail")):
                details = _list(b2["detail"])
                sampled = sample_seconds
        ports = _port_issues(session, details, _list(b.get("lldp")), _list(b.get("optics")))
        floor = an.SEVERITY_RANK[min_severity]
        shown = []
        for p in ports:
            kept = [i for i in p["issues"] if an.SEVERITY_RANK[i["severity"]] >= floor]
            if kept:
                shown.append({k: v for k, v in p.items() if k != "_has_delta"} | {"issues": kept})
        page = shown[pagination.offset : pagination.offset + pagination.limit]
        out: dict[str, Any] = {
            "switch": session.entry.name,
            "ports_checked": len(details),
            "by_severity": {
                s: sum(1 for p in ports if p["severity"] == s)
                for s in ("critical", "warning", "info")
            },
            "total": len(shown),
            "count": len(page),
            "ports": page,
        }
        if sampled:
            out["sampled_over_seconds"] = sampled
        elif ports and not any(p["_has_delta"] for p in ports):
            out["note"] = (
                "Single sample: counters are lifetime totals and growth is unknown. Call again "
                "(or use sample_seconds) to see which are still increasing."
            )
        errs = _errors(b)
        if errs:
            out["unavailable"] = errs
        return out

    @gate.tool(mcp, required=Mode.READ)
    async def get_port_report(
        interface: Annotated[
            str, Field(min_length=1, max_length=32, description="Port, e.g. 'eth-0-24'.")
        ],
        switch: SwitchParam = None,
    ) -> dict[str, Any]:
        """Everything about ONE port in one call: state, speed/duplex/media, rates,
        error counters, last up/down, VLAN membership, MACs learned, LLDP neighbor,
        optic DDM, its config stanza, and any issues found."""
        session = ctx.session(switch)
        if isinstance(session, dict):
            return session
        bad = session.driver.validate_interface(interface)
        if bad:
            return {"error": bad}
        args = {"interface": interface}
        b = await run_batch(
            session,
            {
                "detail": (caps.INTERFACE_DETAIL, args),
                "status": (caps.INTERFACES, {}),
                "vlans": (caps.VLANS, {}),
                "macs": (caps.MAC_TABLE, args),
                "lldp": (caps.LLDP_NEIGHBORS, {}),
                "optic": (caps.TRANSCEIVERS, args),
                "config": (caps.RUNNING_CONFIG, args),
            },
        )
        if isinstance(b, CapError):
            return dict(b)
        detail = _dict(b.get("detail"))
        if not detail:
            err = b.get("detail")
            return {
                "error": err["error"] if isinstance(err, CapError) else "no data for port",
                "switch": session.entry.name,
                "interface": interface,
            }
        status = next((r for r in _list(b.get("status")) if r.get("name") == interface), {})
        lldp = [r for r in _list(b.get("lldp")) if r.get("local_port") == interface]
        optic = next(iter(_list(b.get("optic"))), None)
        untagged = [
            v["vlan_id"] for v in _list(b.get("vlans")) if interface in v.get("untagged", [])
        ]
        tagged = [v["vlan_id"] for v in _list(b.get("vlans")) if interface in v.get("tagged", [])]
        macs = _list(b.get("macs"))
        deltas = an.HISTORY.record(session.entry.name, interface, detail.get("std_counters") or {})
        issues = an.assess_port(
            detail,
            lldp=lldp[0] if lldp and _is_netdev(lldp[0]) else None,
            optic=optic,
            deltas=deltas,
        )
        config = b.get("config")
        config_lines = (
            [
                ln
                for ln in str(config).splitlines()
                if ln.strip() and ln.strip() not in ("!", "Building configuration...")
            ]
            if _ok(config)
            else None
        )
        out: dict[str, Any] = {
            "switch": session.entry.name,
            "interface": interface,
            "up": detail.get("up"),
            "state": detail.get("state"),
            "description": detail.get("description"),
            "mode": status.get("mode"),
            "speed": detail.get("speed"),
            "duplex": detail.get("duplex"),
            "media_type": detail.get("media_type"),
            "max_frame_size": detail.get("max_frame_size"),
            "input_rate": detail.get("input_rate"),
            "output_rate": detail.get("output_rate"),
            "last_up": detail.get("last_up"),
            "last_down": detail.get("last_down"),
            "counters": detail.get("std_counters"),
            "vlans": {"untagged": untagged, "tagged": tagged},
            "macs": {
                "count": len(macs),
                "sample": [{"mac": m["mac"], "vlan": m.get("vlan")} for m in macs[:10]],
            },
            "lldp_neighbor": (
                {
                    k: lldp[0].get(k)
                    for k in ("system_name", "port_id", "port_description", "management_address")
                }
                if lldp
                else None
            ),
            "optic": (
                {k: optic.get(k) for k in ("type", "vendor", "part_number", "ddm", "alarms")}
                if optic
                else None
            ),
            "config": config_lines,
            "issues": issues,
        }
        errs = {k: v for k, v in _errors(b).items() if k != "detail"}
        if errs:
            out["unavailable"] = errs
        return {k: v for k, v in out.items() if v not in (None, [], {})} | {"issues": issues}

    # ------------------------------------------------------------------ fleet-wide

    @gate.tool(mcp, required=Mode.READ)
    async def find_host(
        query: Annotated[
            str,
            Field(
                min_length=3,
                max_length=40,
                description=(
                    "IP address (10.1.2.3), MAC in any format (aa:bb:cc:dd:ee:ff, "
                    "aabb.ccdd.eeff, AA-BB-...), or a partial IP / MAC fragment."
                ),
            ),
        ],
        switch: Annotated[
            str | None,
            Field(default=None, description="Limit to one switch. Default: search ALL switches."),
        ] = None,
    ) -> dict[str, Any]:
        """WHERE IS THIS DEVICE PLUGGED IN? Resolves IP -> MAC (ARP) -> VLAN/port (MAC
        table) on every configured switch, marks ports that are uplinks (LLDP
        neighbor or LAG), and returns the EDGE port the device is actually on. If it
        is only seen via an uplink, names the neighbor switch to add so the trace
        can continue."""
        q = query.strip()
        mac_q = an.normalize_mac(q)
        ip_q = q if an.is_ip(q) else None
        frag = None if (mac_q or ip_q) else q.lower()
        names: list[str | None] = [switch] if switch else _configured_names()

        async def collect(name: str | None) -> dict[str, Any]:
            session = ctx.session(name)
            if isinstance(session, dict):
                return {"switch": name, "error": session.get("error")}
            b = await run_batch(
                session,
                {
                    "arp": (caps.ARP, {}),
                    "macs": (caps.MAC_TABLE, {}),
                    "lldp": (caps.LLDP_NEIGHBORS, {}),
                    "lags": (caps.PORT_CHANNELS, {}),
                    "status": (caps.INTERFACES, {}),
                    "version": (caps.VERSION, {}),
                },
            )
            if isinstance(b, CapError):
                return {"switch": session.entry.name, "error": b["error"]}
            return {"switch": session.entry.name, "host": session.entry.host, **b}

        per = await _for_switches(names, collect)
        unreachable = {str(p["switch"]): p["error"] for p in per if "error" in p}
        live = [p for p in per if "error" not in p]
        index = _switch_index(live)

        # 1. candidate (mac -> ips) from ARP, plus a direct MAC query.
        mac_ips: dict[str, set[str]] = {}
        arp_seen: dict[str, set[str]] = {}
        for p in live:
            for a in _list(p.get("arp")):
                m = an.normalize_mac(str(a.get("mac", "")))
                ip = str(a.get("ip", ""))
                if not m:
                    continue
                hit = (
                    (ip_q and ip == ip_q)
                    or (mac_q and m == mac_q)
                    or (
                        frag
                        and (
                            frag in ip
                            or (len(an.mac_hex(frag)) >= 4 and an.mac_hex(frag) in an.mac_hex(m))
                        )
                    )
                )
                if hit:
                    mac_ips.setdefault(m, set()).add(ip)
                    arp_seen.setdefault(m, set()).add(p["switch"])
        if mac_q:
            mac_ips.setdefault(mac_q, set())
        if frag and len(an.mac_hex(frag)) >= 4:
            for p in live:
                for row in _list(p.get("macs")):
                    m = an.normalize_mac(str(row.get("mac", "")))
                    if m and an.mac_hex(frag) in an.mac_hex(m):
                        mac_ips.setdefault(m, set())

        if not mac_ips:
            return {
                "query": q,
                "found": False,
                "searched": [p["switch"] for p in live],
                "detail": "No ARP or MAC-table entry matched. The device may be idle "
                "(entries age out), on a switch that is not configured, or routed "
                "elsewhere.",
                **({"unreachable": unreachable} if unreachable else {}),
            }
        if len(mac_ips) > 10:
            return {
                "query": q,
                "found": True,
                "ambiguous": True,
                "candidates": [
                    {"mac": m, "ips": sorted(ips)} for m, ips in sorted(mac_ips.items())[:25]
                ],
                "detail": f"{len(mac_ips)} hosts match — narrow the query.",
            }

        hosts = []
        for m, ips in sorted(mac_ips.items()):
            hosts.append(_locate(m, ips, live, index, arp_seen.get(m, set())))
        out: dict[str, Any] = {
            "query": q,
            "found": any(h["locations"] for h in hosts),
            "hosts": hosts,
        }
        if unreachable:
            out["unreachable"] = unreachable
        return out

    @gate.tool(mcp, required=Mode.READ)
    async def get_fleet_summary() -> dict[str, Any]:
        """One row per configured switch: reachable, transport, model, firmware,
        uptime, environment health, ports up/total — plus a firmware-version
        breakdown. Queries every switch in parallel (one login each)."""

        async def row(name: str | None) -> dict[str, Any]:
            session = ctx.session(name)
            if isinstance(session, dict):
                return {"switch": name, "reachable": False, "error": session.get("error")}
            b = await run_batch(
                session,
                {
                    "version": (caps.VERSION, {}),
                    "env": (caps.ENVIRONMENT, {}),
                    "status": (caps.INTERFACES, {}),
                },
            )
            if isinstance(b, CapError):
                return {
                    "switch": session.entry.name,
                    "host": session.entry.host,
                    "reachable": False,
                    "error": b["error"],
                }
            v, env, st = _dict(b.get("version")), _dict(b.get("env")), _list(b.get("status"))
            return {
                "switch": session.entry.name,
                "host": session.entry.host,
                "reachable": True,
                "transport": session.transport_in_use,
                "platform": session.driver.platform,
                "hostname": v.get("hostname"),
                "model": v.get("model"),
                "software_version": v.get("software_version"),
                "uptime": v.get("uptime"),
                "healthy": env.get("healthy"),
                "alerts": env.get("alerts") or [],
                "ports_up": sum(1 for r in st if str(r.get("status", "")).lower() == "up"),
                "ports_total": len(st),
                "hostname_mismatch": (
                    f"switch hostname is '{v.get('hostname')}', configured name is "
                    f"'{session.entry.name}'"
                    if v.get("hostname")
                    and an.norm_name(v.get("hostname")) != an.norm_name(session.entry.name)
                    else None
                ),
            }

        rows = await _for_switches(_configured_names(), row)
        versions: dict[str, list[str]] = {}
        for r in rows:
            if r.get("reachable"):
                key = f"{r.get('model')} {r.get('software_version')}"
                versions.setdefault(key, []).append(str(r["switch"]))
        return {
            "switches": len(rows),
            "reachable": sum(1 for r in rows if r.get("reachable")),
            "unhealthy": [r["switch"] for r in rows if r.get("healthy") is False],
            "hostname_mismatches": [r["switch"] for r in rows if r.get("hostname_mismatch")],
            "firmware": versions,
            "rows": [{k: v for k, v in r.items() if v not in (None, [])} for r in rows],
        }

    @gate.tool(mcp, required=Mode.READ)
    async def get_topology() -> dict[str, Any]:
        """Physical topology from LLDP across all configured switches: deduplicated
        links (switch/port <-> switch/port), which neighbors are managed here, and
        neighbors that are seen but not configured (candidates to add)."""

        async def collect(name: str | None) -> dict[str, Any]:
            session = ctx.session(name)
            if isinstance(session, dict):
                return {"switch": name, "error": session.get("error")}
            b = await run_batch(
                session,
                {
                    "version": (caps.VERSION, {}),
                    "lldp": (caps.LLDP_NEIGHBORS, {}),
                    "mgmt": (caps.MANAGEMENT_IP, {}),
                    "ipif": (caps.IP_INTERFACES, {}),
                },
            )
            if isinstance(b, CapError):
                return {"switch": session.entry.name, "error": b["error"]}
            return {"switch": session.entry.name, "host": session.entry.host, **b}

        per = await _for_switches(_configured_names(), collect)
        live = [p for p in per if "error" not in p]
        index = _switch_index(live)
        links: dict[tuple[Any, ...], dict[str, Any]] = {}
        devices: dict[str, dict[str, Any]] = {}
        endpoints: dict[str, list[str]] = {}
        for p in live:
            for n in _list(p.get("lldp")):
                peer = _match_switch(n, index)
                local = (p["switch"], n.get("local_port"))
                mgmt_ip = _ip_only(n.get("management_address"))
                is_netdev = peer is not None or bool(mgmt_ip and an.is_ip(mgmt_ip))
                if not is_netdev:
                    # Servers / NICs (LLDP from adapter firmware): one compact line each.
                    name = str(n.get("system_name") or "")
                    label = n.get("port_id") or n.get("chassis_id")
                    endpoints.setdefault(p["switch"], []).append(
                        f"{n.get('local_port')}: {label}" + (f" ({name[:40]})" if name else "")
                    )
                    continue
                remote_name = peer or str(n.get("system_name") or n.get("chassis_id"))
                remote = (remote_name, _remote_port(n))
                key = tuple(sorted([local, remote], key=str))
                link = links.setdefault(
                    key,
                    {
                        "a": local[0],
                        "a_port": local[1],
                        "b": remote[0],
                        "b_port": remote[1],
                        "b_managed": peer is not None,
                        "seen_from": set(),
                    },
                )
                link["seen_from"].add(p["switch"])
                if peer is None:
                    dev = devices.setdefault(
                        str(n.get("chassis_id") or remote_name),
                        {
                            "name": remote_name,
                            "management_address": mgmt_ip,
                            "description": (n.get("system_description") or "").split("\n")[0][:80]
                            or None,
                            "seen_on": [],
                        },
                    )
                    dev["seen_on"].append(f"{p['switch']}:{n.get('local_port')}")

        def compact(link: dict[str, Any]) -> dict[str, Any]:
            out_l = {k: link[k] for k in ("a", "a_port", "b", "b_port")}
            if not link["b_managed"]:
                out_l["b_managed"] = False
            elif len(link["seen_from"]) == 1:
                out_l["one_sided"] = True  # managed peer doesn't see us back
            return out_l

        out: dict[str, Any] = {
            "managed_switches": [p["switch"] for p in live],
            "switch_links": [compact(lk) for lk in links.values() if lk["b_managed"]],
            "uplinks_to_unmanaged": [compact(lk) for lk in links.values() if not lk["b_managed"]],
            "unmanaged_network_devices": list(devices.values()),
            "endpoint_ports": {sw: sorted(v, key=_port_key) for sw, v in endpoints.items()},
        }
        unreachable = {str(p["switch"]): p["error"] for p in per if "error" in p}
        if unreachable:
            out["unreachable"] = unreachable
        if devices:
            out["hint"] = (
                "Unmanaged switches on a supported platform (see list_platforms) can be added with "
                "'node804-switch-setup add <name> <management_address> --platform <p>'; other OSes "
                "need their own driver."
            )
        return out

    @gate.tool(mcp, required=Mode.READ)
    async def get_temperature_check(
        switch: Annotated[
            str | None,
            Field(default=None, description="One switch; default: every configured switch."),
        ] = None,
        sample_seconds: Annotated[
            int,
            Field(
                default=0,
                ge=0,
                le=300,
                description=(
                    "Keep sampling for this many seconds within the call (e.g. 120) to see "
                    "whether temperatures are moving or fans are cycling. 0 = one reading."
                ),
            ),
        ] = 0,
        interval_seconds: Annotated[
            int,
            Field(default=30, ge=10, le=120, description="Seconds between in-call readings."),
        ] = 30,
    ) -> dict[str, Any]:
        """Short-term temperature and fan check per switch, least headroom first.

        Per sensor: current temperature, its own alarm limit and margin, and, over
        the readings held in memory (this call's samples plus recent health checks,
        up to 6 h, lost on restart): min/max, change, C/hour and hours-to-alarm once
        readings span 10+ minutes. Also fan speed now/min/max. For "is it heating up
        right now?" — long-term trends belong in a monitoring system, not here.
        """
        names: list[str | None] = [switch] if switch else _configured_names()
        rounds = 1 + (sample_seconds // interval_seconds if sample_seconds else 0)

        async def one(name: str | None) -> dict[str, Any]:
            session = ctx.session(name)
            if isinstance(session, dict):
                return {"switch": name, "error": session.get("error")}
            env: dict[str, Any] = {}
            for i in range(rounds):
                if i:
                    await asyncio.sleep(interval_seconds)
                b = await run_batch(session, {"env": (caps.ENVIRONMENT, {})})
                if isinstance(b, CapError) or not _ok(b.get("env")):
                    if env:  # keep what was already sampled
                        break
                    err = b if isinstance(b, CapError) else b.get("env")
                    return {"switch": session.entry.name, "error": dict(err or {}).get("error")}
                env = _dict(b.get("env"))
                ENV_HISTORY.record(session.entry.name, env)
            tr = ENV_HISTORY.trend(session.entry.name)
            tr["sensors"] = sorted(tr.get("sensors", []), key=lambda e: e.get("margin_c", 1e9))
            return {"switch": session.entry.name, "healthy": env.get("healthy"), **tr}

        rows = await _for_switches(names, one)
        rows.sort(
            key=lambda r: min((e.get("margin_c", 1e9) for e in r.get("sensors", [])), default=1e9)
        )
        out: dict[str, Any] = {"switches": rows}
        if any(r.get("samples", 0) < 2 for r in rows if "error" not in r):
            out["note"] = (
                "Single reading for some switches — pass sample_seconds (e.g. 120) to see "
                "movement. Rates need readings spread over 10+ minutes."
            )
        return out


# --- helpers for fleet tools --------------------------------------------------------


def _trend_for(trend: dict[str, Any], sensor_position: Any) -> dict[str, Any]:
    """Trend entry for the sensor reported by temperature_headroom (matched on position)."""
    best: dict[str, Any] = {}
    for entry in trend.get("sensors", []):
        sid = str(entry["sensor"])
        match = sid.endswith(f":{sensor_position}") or sid == str(sensor_position)
        if match and (not best or entry.get("margin_c", 1e9) < best.get("margin_c", 1e9)):
            best = entry
    return best


def _remote_port(neighbor: dict[str, Any]) -> Any:
    """The neighbor's port name. ArubaOS-Switch advertises a locally assigned number
    (ifIndex, e.g. '129') as the LLDP port ID and the port name ('E1') as the port
    description; prefer the description then, so both ends of a link pair up."""
    port_id = neighbor.get("port_id")
    desc = str(neighbor.get("port_description") or "")
    if str(port_id or "").isdigit() and re.fullmatch(r"[\w/.\-]{1,16}", desc):
        return desc
    return port_id


def _is_netdev(neighbor: dict[str, Any]) -> bool:
    """Is this LLDP neighbor a network device (so the port is an uplink)?

    Access ports see PCs, IP phones and paging units speaking LLDP too. Phones
    and stations are endpoints even though IP phones also report "Bridge" (for
    the PC port behind them); otherwise a management IP or a Bridge/Router/WLAN
    capability marks a network device.
    """
    caps = str(neighbor.get("system_capabilities") or "").lower()
    if "telephone" in caps or "station" in caps:
        return False
    if an.is_ip(_ip_only(neighbor.get("management_address")) or ""):
        return True
    return any(c in caps for c in ("bridge", "router", "wlan"))


def _is_float(v: Any) -> bool:
    try:
        float(v)
        return True
    except (TypeError, ValueError):
        return False


def _switch_index(live: list[dict[str, Any]]) -> dict[str, str]:
    """Map every known IP / normalized hostname of a configured switch -> its name."""
    idx: dict[str, str] = {}
    for p in live:
        name = p["switch"]
        idx[str(p.get("host"))] = name
        host = _dict(p.get("version")).get("hostname")
        if host:
            idx["name:" + an.norm_name(host)] = name
        mgmt = _ip_only(_dict(p.get("mgmt")).get("ip_address"))
        if mgmt:
            idx[mgmt] = name
        for r in _list(p.get("ipif")):
            ip = _ip_only(r.get("ip_address"))
            if ip:
                idx[ip] = name
    return idx


def _match_switch(neighbor: dict[str, Any], idx: dict[str, str]) -> str | None:
    """Neighbor -> configured switch name. Management IP is authoritative: hostnames
    on switches can be wrong (the config name is the source of truth), so the
    hostname fallback is used only when the neighbor advertises no IP."""
    mgmt = _ip_only(neighbor.get("management_address"))
    if mgmt and an.is_ip(mgmt):
        return idx.get(mgmt)
    return idx.get("name:" + an.norm_name(neighbor.get("system_name")))


def _port_key(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text.split(":")[0])) or (0,)


def _locate(
    mac: str,
    ips: set[str],
    live: list[dict[str, Any]],
    index: dict[str, str],
    arp_seen: set[str],
) -> dict[str, Any]:
    locations: list[dict[str, Any]] = []
    for p in live:
        lldp_by_port = {r.get("local_port"): r for r in _list(p.get("lldp"))}
        lag_members = {
            g["name"]: [m["port"] for m in g.get("members", [])] for g in _list(p.get("lags"))
        }
        desc = {r.get("name"): r.get("description") for r in _list(p.get("status"))}
        for row in _list(p.get("macs")):
            if an.normalize_mac(str(row.get("mac", ""))) != mac:
                continue
            port = str(row.get("port"))
            neighbor = lldp_by_port.get(port) or next(
                (lldp_by_port[m] for m in lag_members.get(port, []) if m in lldp_by_port), None
            )
            if neighbor is not None and not (
                _match_switch(neighbor, index) or _is_netdev(neighbor)
            ):
                neighbor = None  # a PC / phone speaking LLDP: this is the edge port
            loc: dict[str, Any] = {
                "switch": p["switch"],
                "port": port,
                "vlan": row.get("vlan"),
                "type": row.get("type"),
                "uplink": neighbor is not None,
            }
            if desc.get(port):
                loc["description"] = desc[port]
            if neighbor:
                peer = _match_switch(neighbor, index)
                # Configured name wins over the (possibly wrong) hostname on the switch.
                loc["via_neighbor"] = peer or neighbor.get("system_name")
                loc["neighbor_managed"] = peer is not None
                if not peer and neighbor.get("management_address"):
                    loc["neighbor_address"] = neighbor.get("management_address")
            locations.append(loc)

    mac_hex = an.mac_hex(mac)
    edge = [loc for loc in locations if not loc["uplink"]]
    out: dict[str, Any] = {"mac": mac, "ips": sorted(ips), "locations": locations}
    if arp_seen:
        out["arp_on"] = sorted(arp_seen)
    if edge:
        out["edge"] = edge[0] if len(edge) == 1 else edge
        out["answer"] = "; ".join(
            f"{e['switch']} port {e['port']} (VLAN {e['vlan']})" for e in edge
        )
    elif locations:
        nxt = sorted({loc.get("via_neighbor") or "?" for loc in locations})
        unmanaged = [loc for loc in locations if not loc.get("neighbor_managed")]
        out["answer"] = (
            "Only seen via uplink(s) toward "
            + ", ".join(nxt)
            + ". "
            + (
                (
                    "Add that switch ("
                    if len({loc.get("neighbor_address") for loc in unmanaged}) == 1
                    else "Add those switches ("
                )
                + ", ".join(sorted({str(loc.get("neighbor_address")) for loc in unmanaged}))
                + ") to trace to the edge port."
                if unmanaged
                else "The managed neighbor does not have it in its MAC table (aged out?)."
            )
        )
    else:
        lldp_hits = [
            f"{p['switch']} port {n.get('local_port')}"
            for p in live
            for n in _list(p.get("lldp"))
            if mac_hex
            in (an.mac_hex(str(n.get("chassis_id", ""))), an.mac_hex(str(n.get("port_id", ""))))
        ]
        if lldp_hits:
            out["answer"] = (
                "Not in any MAC table, but it is an LLDP neighbor on "
                + "; ".join(lldp_hits)
                + " (a NIC announcing itself via LLDP; its traffic may use a different MAC)."
            )
            out["lldp_on"] = lldp_hits
        elif ips:
            out["answer"] = (
                "Known from ARP but not in any MAC table — the entry may have aged out "
                "(idle device) or the device sits behind a router."
            )
        else:
            out["answer"] = "Not found in any ARP table, MAC table, or LLDP neighbor list."
    return out


__all__ = ["register_diagnostic_tools"]
