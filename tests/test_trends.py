from __future__ import annotations

from switch_mcp.trends import RETENTION_HOURS, EnvHistory, extract_readings


def env(board: float, chip: float, fan: str = "40%") -> dict[str, object]:
    return {
        "healthy": True,
        "alerts": [],
        "fan_module": [{"fanid": "1", "speed": fan, "status": "OK"}],
        "sensor_status": [
            {
                "index": "1",
                "temperature": str(board),
                "upper_alarm": "70",
                "position": "AROUND_CHIP",
            },
            {
                "index": "3",
                "temperature": str(chip),
                "upper_alarm": "100",
                "position": "SWITCH_CHIP",
            },
        ],
    }


def test_extract_readings() -> None:
    sensors, fans = extract_readings(env(64, 77, "60%"))
    assert fans == [60.0]
    assert sensors[0] == {"sensor": "1:AROUND_CHIP", "temp": 64.0, "alarm": 70.0}


def test_rising_trend_rate_and_time_to_alarm() -> None:
    h = EnvHistory()
    t0 = 1_000_000.0
    # board climbs 60 -> 64 C over 2 h (2 C/h), fans step 40 -> 60 %
    for i in range(9):
        h.record("sw", env(60 + i * 0.5, 75, "60%" if i > 5 else "40%"), now=t0 + i * 900)
    tr = h.trend("sw", now=t0 + 8 * 900)
    board = next(s for s in tr["sensors"] if s["sensor"] == "1:AROUND_CHIP")
    assert board["now_c"] == 64.0 and board["margin_c"] == 6.0
    assert board["rate_c_per_h"] == 2.0
    assert board["hours_to_alarm"] == 3.0
    assert board["change_1h_c"] == 2.0 and board["change_c"] == 4.0
    assert tr["fan_pct"] == {"now": 60.0, "min": 40.0, "max": 60.0}
    assert tr["samples"] == 9 and tr["window_min"] == 120.0


def test_short_check_shows_movement_but_no_rate() -> None:
    h = EnvHistory()
    for i, (temp, fan) in enumerate([(64, "40%"), (65, "60%"), (65, "40%")]):
        h.record("sw", env(temp, 77, fan), now=1000.0 + i * 30)
    tr = h.trend("sw", now=1060.0)
    board = tr["sensors"][0]
    assert board["change_c"] == 1.0 and board["min_c"] == 64.0
    assert "rate_c_per_h" not in board  # 1 minute is too short for a rate
    assert tr["fan_pct"] == {"now": 40.0, "min": 40.0, "max": 60.0}


def test_flat_trend_has_no_time_to_alarm() -> None:
    h = EnvHistory()
    for i in range(5):
        h.record("sw", env(55, 70), now=1000.0 + i * 600)
    board = h.trend("sw", now=1000.0 + 2400)["sensors"][0]
    assert board["rate_c_per_h"] == 0.0 and "hours_to_alarm" not in board


def test_old_readings_pruned_in_memory() -> None:
    h = EnvHistory()
    h.record("sw", env(50, 70), now=1000.0)
    h.record("sw", env(55, 70), now=1000.0 + RETENTION_HOURS * 3600 + 1)
    assert len(h.samples("sw")) == 1
