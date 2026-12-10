"""OS-agnostic diagnostic logic used by the composite tools.

Everything here works on the *parsed* capability output (standard field names
such as ``std_counters``, ``last_down``, ``alarms``), never on CLI text, so it
applies unchanged to any driver that fills those fields. All functions are
pure except :class:`CounterHistory`, which keeps in-memory samples so a second
call can report counter deltas ("+312 CRC since 10:02").
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

SEVERITY_RANK: Final = {"critical": 3, "warning": 2, "info": 1}

_MAC_HEX_RE: Final = re.compile(r"[^0-9a-fA-F]")
_IP_RE: Final = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# --- identifiers -------------------------------------------------------------


def normalize_mac(value: str) -> str | None:
    """Any common MAC spelling -> ``aaaa.bbbb.cccc`` (None if not a full MAC)."""
    hexdigits = _MAC_HEX_RE.sub("", value).lower()
    if len(hexdigits) != 12:
        return None
    return f"{hexdigits[0:4]}.{hexdigits[4:8]}.{hexdigits[8:12]}"


def mac_hex(value: str) -> str:
    return _MAC_HEX_RE.sub("", value).lower()


def is_ip(value: str) -> bool:
    return bool(_IP_RE.match(value.strip()))


def norm_name(value: str | None) -> str:
    return re.sub(r"[^0-9a-z]", "", (value or "").lower())


# --- time ---------------------------------------------------------------------


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(value.strip()[:19], fmt)
        except ValueError:
            continue
    return None


# --- counters history -----------------------------------------------------------


@dataclass
class _Sample:
    at: float
    counters: dict[str, int]


class CounterHistory:
    """Remembers the last counter sample per (switch, port) for delta reporting."""

    def __init__(self) -> None:
        self._samples: dict[tuple[str, str], _Sample] = {}
        self._lock = threading.Lock()

    def record(
        self, switch: str, port: str, counters: dict[str, int], now: float | None = None
    ) -> tuple[dict[str, int], float] | None:
        """Store ``counters``; return ``(deltas, seconds_since_previous)`` or None
        on the first sample. A counter that went DOWN (cleared / reboot) resets."""
        now = time.time() if now is None else now
        with self._lock:
            prev = self._samples.get((switch, port))
            self._samples[(switch, port)] = _Sample(now, dict(counters))
        if prev is None:
            return None
        if any(counters.get(k, 0) < v for k, v in prev.counters.items()):
            return None  # counters were cleared — no meaningful delta
        deltas = {k: counters.get(k, 0) - prev.counters.get(k, 0) for k in counters}
        return deltas, now - prev.at

    def has_switch(self, switch: str) -> bool:
        with self._lock:
            return any(sw == switch for sw, _ in self._samples)

    def reset(self) -> None:
        with self._lock:
            self._samples.clear()


HISTORY = CounterHistory()


# --- per-port assessment ------------------------------------------------------------

# (counter, label, ratio_for_warning, denominator)
_ERROR_CHECKS: Final = (
    ("in_crc", "CRC errors", 1e-6, "in_packets"),
    ("in_errors", "input errors", 1e-6, "in_packets"),
    ("out_errors", "output errors", 1e-6, "out_packets"),
    ("in_runts", "runts", 1e-5, "in_packets"),
    ("in_giants", "giants (frames over max frame size)", 1e-3, "in_packets"),
    ("out_discards", "output discards", 1e-3, "out_packets"),
    ("in_discards", "input discards", 1e-3, "in_packets"),
)

_MEDIA_MBPS: Final = (
    ("400G", 400_000), ("100G", 100_000), ("50G", 50_000), ("40G", 40_000),
    ("25G", 25_000), ("10G", 10_000), ("5G", 5_000), ("2.5G", 2_500), ("1000BASE", 1_000),
    ("1G", 1_000), ("100BASE", 100),
)  # fmt: skip


def media_capability_mbps(media: str | None) -> int | None:
    m = (media or "").upper()
    for token, mbps in _MEDIA_MBPS:
        if token in m:
            return mbps
    return None


def _issue(severity: str, check: str, detail: str) -> dict[str, str]:
    return {"severity": severity, "check": check, "detail": detail}


def assess_port(
    detail: dict[str, Any],
    *,
    lldp: dict[str, Any] | None = None,
    optic: dict[str, Any] | None = None,
    deltas: tuple[dict[str, int], float] | None = None,
    flap_window_hours: float = 24.0,
) -> list[dict[str, str]]:
    """Return issues for one port, most severe first. Empty list = clean."""
    issues: list[dict[str, str]] = []
    up = bool(detail.get("up"))
    counters: dict[str, int] = detail.get("std_counters") or {}
    delta_map, delta_secs = deltas if deltas else ({}, 0.0)

    for key, label, warn_ratio, denom_key in _ERROR_CHECKS:
        total = counters.get(key, 0)
        if not total:
            continue
        if key == "in_giants" and _jumbo_not_dropped(detail, counters):
            # Some FSOS builds count every frame > 1518 B as a "giant" even when it
            # is under the port's max frame size; with zero input errors these are
            # jumbo frames (iSCSI / vMotion) being forwarded, not dropped. Not an issue.
            continue
        delta = delta_map.get(key)
        denom = counters.get(denom_key, 0)
        ratio = total / denom if denom else 1.0
        pct = f"{ratio * 100:.4f}% of {denom_key.replace('_', ' ')}" if denom else "no traffic"
        if delta:
            sev, growth = "warning", "increasing"
            text = f"{label}: +{delta:,} in the last {_dur(delta_secs)} ({total:,} total, {pct})"
        elif deltas:
            sev, growth = "info", "stable"
            text = f"{label}: {total:,} lifetime ({pct}), not increasing since last check"
        else:
            # First sample: a lifetime counter alone can't tell an old event from a
            # live problem (switches here run 300+ days without a clear). Never a
            # warning on its own; callers re-sample to learn the growth.
            sev, growth = "info", "unknown"
            notable = " — high, recheck" if ratio >= warn_ratio else ""
            text = f"{label}: {total:,} lifetime ({pct}){notable}"
        issue = _issue(sev, key, text)
        issue["growth"] = growth
        if growth == "unknown" and ratio >= warn_ratio:
            issue["recheck"] = "true"
        issues.append(issue)

    if up and str(detail.get("duplex", "")).lower().startswith("half"):
        issues.append(_issue("warning", "duplex", "link is up at HALF duplex"))

    cap = media_capability_mbps(detail.get("media_type"))
    speed = detail.get("speed_mbps")
    if up and cap and isinstance(speed, int) and speed < cap:
        issues.append(
            _issue(
                "info",
                "speed",
                f"negotiated {detail.get('speed') or f'{speed} Mb/s'} on a {cap // 1000 or cap}"
                f"{'G' if cap >= 1000 else 'M'}-capable port",
            )
        )

    now = parse_ts(detail.get("system_time"))
    last_down = parse_ts(detail.get("last_down"))
    if now and last_down:
        hours = (now - last_down).total_seconds() / 3600
        if 0 <= hours <= flap_window_hours:
            issues.append(
                _issue(
                    "warning" if up else "info",
                    "flap",
                    f"link went down at {detail.get('last_down')} UTC ({hours:.1f} h ago)"
                    + (", now back up" if up else ""),
                )
            )

    for alarm in (optic or {}).get("alarms", []) or []:
        sev = "critical" if alarm.endswith("_alarm") else "warning"
        issues.append(_issue(sev, "optic", f"DDM {alarm.replace(':', ' ')}"))
    invalid = (optic or {}).get("dom_invalid")
    if invalid:
        issues.append(
            _issue(
                "info",
                "optic",
                "module reports invalid DOM data (high and low alarms both set for "
                f"{', '.join(invalid)}); readings ignored",
            )
        )

    neighbor = (lldp or {}).get("system_name")
    desc = detail.get("description")
    if neighbor and desc and norm_name(neighbor) not in norm_name(desc):
        issues.append(
            _issue(
                "info",
                "description",
                f"description '{desc}' doesn't mention LLDP neighbor '{neighbor}'",
            )
        )

    issues.sort(key=lambda i: -SEVERITY_RANK[i["severity"]])
    return issues


def _jumbo_not_dropped(detail: dict[str, Any], counters: dict[str, int]) -> bool:
    try:
        mfs = int(str(detail.get("max_frame_size") or 0))
    except ValueError:
        mfs = 0
    return mfs > 1600 and counters.get("in_errors", 0) == 0


def temperature_headroom(env: dict[str, Any]) -> dict[str, Any] | None:
    """Sensor closest to ITS OWN upper alarm (sensors differ: 70 C board vs 100 C chip)."""
    best: dict[str, Any] | None = None
    for rows in env.values():
        if not isinstance(rows, list):
            continue
        for r in rows:
            if not isinstance(r, dict):
                continue
            try:
                temp = float(r["temperature"])
                limit = float(r.get("upper_alarm") or r.get("high_alarm") or "nan")
            except (KeyError, TypeError, ValueError):
                continue
            if limit != limit:  # NaN: no limit published
                continue
            margin = limit - temp
            if best is None or margin < best["margin_c"]:
                best = {
                    "sensor": r.get("position") or r.get("index"),
                    "temperature_c": temp,
                    "alarm_c": limit,
                    "margin_c": round(margin, 1),
                }
    return best


def worst(issues: list[dict[str, str]]) -> str | None:
    if not issues:
        return None
    return max(issues, key=lambda i: SEVERITY_RANK[i["severity"]])["severity"]


def _dur(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f}s"
    if seconds < 7200:
        return f"{seconds / 60:.0f}m"
    return f"{seconds / 3600:.1f}h"


# --- logs / ntp ------------------------------------------------------------------------

_LOG_SEV_RE: Final = re.compile(
    r"-(emerg|emergencies|alert|alerts|crit|critical|err|error|errors|warning|warnings|"
    r"notice|notifications|info|informational|debug|debugging|[0-7])\s*:",
    re.IGNORECASE,
)
_SEV_CANON: Final = {
    "emergencies": "emerg", "alerts": "alert", "critical": "crit", "error": "err",
    "errors": "err", "warnings": "warning", "notifications": "notice",
    "informational": "info", "debugging": "debug",
    # FSOS 3.0.x logs the numeric syslog level: "IMISH-6: ...".
    "0": "emerg", "1": "alert", "2": "crit", "3": "err", "4": "warning", "5": "notice",
    "6": "info", "7": "debug",
}  # fmt: skip
_PROBLEM_SEVS: Final = {"emerg", "alert", "crit", "err", "warning"}
# Numeric severity in the message tag: Cisco / Arista / NX-OS "%LINK-3-UPDOWN:",
# HPE Comware / Huawei "IFNET/3/PHY_UPDOWN" (also "%%10IFNET/3/..." on Comware).
_LOG_TAG_SEV_RE: Final = re.compile(
    r"%[A-Z][\w]*-([0-7])-[A-Z][\w]*:|\b[A-Z][A-Z0-9_]*/([0-7])/[A-Za-z]"
)


def summarize_logs(
    text: str, *, keep: int = 5, ignore: re.Pattern[str] | None = None
) -> dict[str, Any]:
    counts: dict[str, int] = {}
    problems: list[str] = []
    lines = [ln for ln in text.splitlines() if ln.strip()]
    ignored = 0
    if ignore is not None:
        kept = [ln for ln in lines if not ignore.search(ln)]
        ignored, lines = len(lines) - len(kept), kept
    for line in lines:
        m = _LOG_SEV_RE.search(line)
        if m:
            sev = m.group(1).lower()
        else:
            t = _LOG_TAG_SEV_RE.search(line)
            if not t:
                continue
            sev = t.group(1) or t.group(2)
        sev = _SEV_CANON.get(sev, sev)
        counts[sev] = counts.get(sev, 0) + 1
        if sev in _PROBLEM_SEVS:
            problems.append(line.strip())
    out: dict[str, Any] = {
        "lines_scanned": len(lines),
        "by_severity": counts,
        "recent_problems": problems[-keep:] if keep else [],
    }
    if ignored:
        out["ignored_self_caused"] = ignored
    return out


def ntp_state(text: str) -> dict[str, Any]:
    """NTP state from either an ntpq-style association table (synced peer marked
    '*', FSOS) or a key/value status page ('Synchronization Status : ...', ArubaOS-Switch)."""
    # AOS-CX: "Synchronized to NTP Server 10.0.0.1 at stratum 3." / "Not synchronized ..."
    cx = re.search(r"(?im)^\s*Synchronized to (?:NTP Server )?(\S+?)\.?\s+at stratum (\d+)", text)
    if cx:
        return {"synced": True, "peer": cx.group(1), "stratum": int(cx.group(2))}
    if re.search(r"(?im)^\s*Not synchronized with an NTP server", text):
        return {"synced": False, "peers_configured": "NTP" in text}
    # Cisco IOS "show ntp status": "Clock is synchronized, stratum 3, reference is 10.0.0.1"
    ios = re.search(r"(?im)^\s*Clock is (synchronized|unsynchronized)\b(.*)$", text)
    if ios:
        ios_state: dict[str, Any] = {"synced": ios.group(1).lower() == "synchronized"}
        st = re.search(r"stratum (\d+)", ios.group(2))
        ref = re.search(r"reference is (\S+?),?\s*$", ios.group(2))
        if ios_state["synced"] and st:
            ios_state["stratum"] = int(st.group(1))
        if ios_state["synced"] and ref:
            ios_state["peer"] = ref.group(1)
        return ios_state
    # Arista "show ntp status": "synchronised to NTP server (10.0.0.1) at stratum 2"
    eos = re.search(r"(?im)^\s*synchroni[sz]ed to NTP server \((\S+)\) at stratum (\d+)", text)
    if eos:
        return {"synced": True, "peer": eos.group(1), "stratum": int(eos.group(2))}
    if re.search(r"(?im)^\s*unsynchroni[sz]ed\b", text):
        return {"synced": False, "peers_configured": True}
    # HPE Comware "display ntp-service status" / Huawei "display ntp status":
    # "Clock status: synchronized" (or "unsynchronized"), "Reference clock ID: x".
    cw = re.search(r"(?im)^\s*Clock status\s*:\s*(\S+)", text)
    if cw:
        cw_state: dict[str, Any] = {"synced": cw.group(1).lower() == "synchronized"}
        ref = re.search(r"(?im)^\s*Reference clock ID\s*:\s*(\S+)", text)
        st = re.search(r"(?im)^\s*Clock stratum\s*:\s*(\d+)", text)
        if cw_state["synced"] and ref:
            cw_state["peer"] = ref.group(1)
        if cw_state["synced"] and st:
            cw_state["stratum"] = int(st.group(1))
        return cw_state
    sync = re.search(r"(?im)^\s*Synchronization Status\s*:\s*(\S+)", text)
    if sync:
        state: dict[str, Any] = {"synced": sync.group(1).lower() == "synchronized"}
        for key, pat in (
            ("peer", r"Reference ID\s*:\s*(\S+)"),
            ("stratum", r"Stratum Number\s*:\s*(\d+)"),
            ("offset_s", r"Clock Offset\s*:\s*(-?[\d.]+)\s*sec"),
        ):
            m = re.search(pat, text)
            if m:
                state[key] = (
                    int(m.group(1)) if key == "stratum" else
                    float(m.group(1)) if key == "offset_s" else m.group(1)
                )  # fmt: skip
        return state
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("*") and len(s) > 1:
            parts = s[1:].split()
            # Cisco marks configured peers '~' ("*~10.0.0.1").
            out: dict[str, Any] = {"synced": True, "peer": parts[0].lstrip("~")}
            if len(parts) > 2 and parts[2].isdigit():
                out["stratum"] = int(parts[2])
            return out
    has_peers = any(re.match(r"^\s*[ +#x.\-o]?\d", ln) for ln in text.splitlines())
    return {"synced": False, "peers_configured": has_peers}


__all__ = [
    "HISTORY",
    "SEVERITY_RANK",
    "CounterHistory",
    "assess_port",
    "is_ip",
    "mac_hex",
    "media_capability_mbps",
    "norm_name",
    "normalize_mac",
    "ntp_state",
    "parse_ts",
    "summarize_logs",
    "worst",
]
