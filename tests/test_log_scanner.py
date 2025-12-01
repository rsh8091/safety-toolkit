"""Very small starter test for log_scanner."""

from src import log_scanner


def test_count_severities_basic():
    lines = [
        "INFO starting",
        "WARN something",
        "ERROR bad",
        "CRITICAL really bad",
    ]
    counts = log_scanner.count_severities(lines)
    assert counts["INFO"] == 1
    assert counts["WARN"] == 1
    assert counts["ERROR"] == 1
    assert counts["CRITICAL"] == 1
