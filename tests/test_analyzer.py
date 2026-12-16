import os
from datetime import datetime, timedelta

import analyzer

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "sample_logs.txt")
T0 = datetime(2026, 1, 1, 12, 0, 0)


def times(*seconds):
    return [T0 + timedelta(seconds=s) for s in seconds]


def test_max_window_finds_busiest_window_not_first():
    # First window holds 2 events, a later one holds 4.
    count, start, end = analyzer.max_window(times(0, 10, 200, 210, 220, 230), 60)
    assert count == 4
    assert start == T0 + timedelta(seconds=200)
    assert end == T0 + timedelta(seconds=230)


def test_max_window_handles_unsorted_input():
    assert analyzer.max_window(times(30, 0, 50), 60)[0] == 3


def test_detect_brute_force_severity_levels():
    alerts = analyzer.detect_brute_force({
        "1.1.1.1": times(0, 5, 10),
        "2.2.2.2": times(0, 5, 10, 15, 20),
        "3.3.3.3": times(0, 120, 240),
    })
    by_ip = {a["ip"]: a for a in alerts}
    assert by_ip["1.1.1.1"]["severity"] == "MEDIUM"
    assert by_ip["2.2.2.2"]["severity"] == "HIGH"
    assert "3.3.3.3" not in by_ip


def test_parse_logs_skips_malformed_lines(tmp_path):
    log = tmp_path / "x.log"
    log.write_text(
        "2026-01-01 12:00:00 1.1.1.1 Login_Failed\n"
        "garbage line\n"
        "2026-13-45 99:00:00 1.1.1.1 Login_Failed\n"
        "\n"
        "2026-01-01 12:00:05 1.1.1.1 Login_Success\n"
    )
    failed, skipped = analyzer.parse_logs(log)
    assert len(failed["1.1.1.1"]) == 1
    assert skipped == 2


def test_sample_logs_end_to_end(tmp_path):
    alerts = analyzer.main(["-f", SAMPLE, "-o", str(tmp_path / "a.json")])
    by_ip = {a["ip"]: a for a in alerts}
    assert by_ip["10.0.0.8"]["severity"] == "HIGH"
    assert by_ip["192.168.1.10"]["failed_attempts"] == 4
    assert "192.168.1.20" not in by_ip  # attempts spread over minutes
    assert "172.16.0.2" not in by_ip


def test_wider_window_catches_slow_attack(tmp_path):
    alerts = analyzer.main(["-f", SAMPLE, "-o", str(tmp_path / "a.json"), "-w", "600"])
    assert "192.168.1.20" in {a["ip"] for a in alerts}
