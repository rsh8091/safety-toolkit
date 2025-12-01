"""Starter test for telemetry_investigator."""

from src import telemetry_investigator


def test_time_to_mitigation():
    events = [
        {
            "time": "2025-12-01T10:00:00Z",
            "event": "Something bad",
            "source": "Monitoring",
            "severity": "CRITICAL",
        },
        {
            "time": "2025-12-01T10:05:00Z",
            "event": "Mitigation applied",
            "source": "Engineer",
            "severity": "INFO",
        },
    ]
    minutes = telemetry_investigator.time_to_mitigation(events)
    assert minutes == 5.0
