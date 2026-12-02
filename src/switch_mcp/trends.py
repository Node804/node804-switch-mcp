"""Short-lived, in-memory temperature / fan-speed samples.

The MCP does short checks only: readings taken during this server's lifetime
(health summaries, temperature checks, and samples taken inside one call) are
kept in memory for ``RETENTION_HOURS`` so a check can say "up 2C in the last
20 minutes" or "fans cycling 40-60%". Nothing is written to disk and nothing
samples in the background. Long-term trending belongs in a monitoring system
(SNMP), not here.

Works on the parsed ENVIRONMENT capability output, so any driver whose
environment rows carry ``temperature`` (+ optional ``upper_alarm``) and fan
rows carry ``speed`` like ``"60%"`` gets this for free.
"""

from __future__ import annotations

import re
import threading
import time
from typing import Any, Final

RETENTION_HOURS: Final = 6
RATE_MIN_SPAN_S: Final = 600  # a C/hour rate needs readings spread over >= 10 min
_PCT_RE: Final = re.compile(r"^(\d+(?:\.\d+)?)\s*%$")


def extract_readings(env: dict[str, Any]) -> tuple[list[dict[str, Any]], list[float]]:
    """Parsed environment -> (temperature sensors, fan speeds in %)."""
    sensors: list[dict[str, Any]] = []
    fans: list[float] = []
    for rows in env.values():
        if not isinstance(rows, list):
            continue
        for r in rows:
            if not isinstance(r, dict):
                continue
            if "temperature" in r:
                try:
                    temp = float(r["temperature"])
                except (TypeError, ValueError):
                    continue
                alarm: float | None
                try:
                    alarm = float(r.get("upper_alarm") or r.get("high_alarm") or "")
                except ValueError:
                    alarm = None
                sid = f"{r.get('index', '?')}"
                if r.get("position"):
                    sid += f":{r['position']}"
                sensors.append({"sensor": sid, "temp": temp, "alarm": alarm})
            speed = r.get("speed")
            if isinstance(speed, str) and (m := _PCT_RE.match(speed.strip())):
                fans.append(float(m.group(1)))
    return sensors, fans


class EnvHistory:
    """Per-switch readings from this server's lifetime, pruned to RETENTION_HOURS."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: list[dict[str, Any]] = []

    def record(self, switch: str, env: dict[str, Any], now: float | None = None) -> None:
        sensors, fans = extract_readings(env)
        if not sensors and not fans:
            return
        t = time.time() if now is None else now
        row = {
            "t": round(t, 1),
            "sw": switch,
            "s": {s["sensor"]: s["temp"] for s in sensors},
            "a": {s["sensor"]: s["alarm"] for s in sensors if s["alarm"] is not None},
            "f": max(fans) if fans else None,
        }
        cutoff = t - RETENTION_HOURS * 3600
        with self._lock:
            self._rows = [r for r in self._rows if r["t"] >= cutoff]
            self._rows.append(row)

    def samples(self, switch: str) -> list[dict[str, Any]]:
        with self._lock:
            return [r for r in self._rows if r.get("sw") == switch]

    def reset(self) -> None:
        with self._lock:
            self._rows = []

    def trend(self, switch: str, now: float | None = None) -> dict[str, Any]:
        """Per-sensor summary over the readings held for one switch."""
        rows = self.samples(switch)
        if not rows:
            return {"samples": 0}
        now = time.time() if now is None else now
        latest = rows[-1]
        out_sensors: list[dict[str, Any]] = []
        for sensor, temp in latest["s"].items():
            series = [(r["t"], r["s"][sensor]) for r in rows if sensor in r.get("s", {})]
            alarm = latest.get("a", {}).get(sensor)
            entry: dict[str, Any] = {"sensor": sensor, "now_c": temp}
            if alarm is not None:
                entry["alarm_c"] = alarm
                entry["margin_c"] = round(alarm - temp, 1)
            if len(series) > 1:
                temps = [v for _, v in series]
                entry["min_c"], entry["max_c"] = min(temps), max(temps)
                entry["change_c"] = round(temp - series[0][1], 1)
                base = _value_at(series, now - 3600)
                if base is not None:
                    entry["change_1h_c"] = round(temp - base, 1)
                rate = _rate_per_hour(series)
                if rate is not None:
                    entry["rate_c_per_h"] = round(rate, 2)
                    if rate > 0.2 and alarm is not None and alarm > temp:
                        entry["hours_to_alarm"] = round((alarm - temp) / rate, 1)
            out_sensors.append(entry)
        fans = [r["f"] for r in rows if r.get("f") is not None]
        out: dict[str, Any] = {
            "samples": len(rows),
            "window_min": round((latest["t"] - rows[0]["t"]) / 60, 1),
            "sensors": out_sensors,
        }
        if fans:
            out["fan_pct"] = {"now": fans[-1], "min": min(fans), "max": max(fans)}
        return out


def _value_at(series: list[tuple[float, float]], at: float) -> float | None:
    """Latest reading at or before ``at`` (None if no reading is that old)."""
    older = [v for t, v in series if t <= at]
    return older[-1] if older else None


def _rate_per_hour(series: list[tuple[float, float]]) -> float | None:
    """Least-squares slope over the held readings (needs >=3 points over >=10 min)."""
    if len(series) < 3 or series[-1][0] - series[0][0] < RATE_MIN_SPAN_S:
        return None
    n = len(series)
    mt = sum(t for t, _ in series) / n
    mv = sum(v for _, v in series) / n
    den = sum((t - mt) ** 2 for t, _ in series)
    if den == 0:
        return None
    slope = sum((t - mt) * (v - mv) for t, v in series) / den
    return slope * 3600


ENV_HISTORY = EnvHistory()

__all__ = ["ENV_HISTORY", "RETENTION_HOURS", "EnvHistory", "extract_readings"]
