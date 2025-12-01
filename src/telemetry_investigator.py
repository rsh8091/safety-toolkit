"""
Telemetry Investigator

Perform a simple analysis over events or incident data.
"""

import argparse
import json
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List


def parse_time(timestamp: str) -> datetime:
    """Parse a simple ISO-8601-like timestamp (e.g. '2025-12-01T10:05:00Z')."""
    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1]
    return datetime.fromisoformat(timestamp)


def load_events(path: str) -> List[Dict[str, Any]]:
    """Load a list of event dictionaries from a JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def sort_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort events by their 'time' field."""
    return sorted(events, key=lambda e: parse_time(e.get("time", "")))


def summarize_by_severity(events: List[Dict[str, Any]]) -> Counter:
    """Count events by 'severity' field."""
    counter = Counter()
    for e in events:
        sev = (e.get("severity") or "UNKNOWN").upper()
        counter[sev] += 1
    return counter


def time_to_mitigation(events: List[Dict[str, Any]]) -> float:
    """
    Return the number of minutes between the first CRITICAL event
    and the first mitigation event, if both exist. Otherwise return -1.
    """
    first_critical = None
    first_mitigation = None

    for e in sort_events(events):
        sev = (e.get("severity") or "").upper()
        time = parse_time(e.get("time", ""))
        if sev == "CRITICAL" and first_critical is None:
            first_critical = time
        if "mitigation" in (e.get("event") or "").lower() and first_mitigation is None:
            first_mitigation = time

    if first_critical and first_mitigation:
        delta = first_mitigation - first_critical
        return delta.total_seconds() / 60.0
    return -1.0


def print_timeline(events: List[Dict[str, Any]]) -> None:
    """Print a simple chronological timeline of events."""
    print("Incident Timeline:")
    for e in events:
        time_str = e.get("time", "<no-time>")
        event = e.get("event", "<no-event>")
        source = e.get("source", "<no-source>")
        severity = e.get("severity", "UNKNOWN")
        print(f"  {time_str} | {source} | {severity} | {event}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze incident events or telemetry.")
    parser.add_argument("--events", required=True, help="Path to JSON file containing event data.")
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    events = load_events(args.events)
    sorted_events = sort_events(events)
    print_timeline(sorted_events)

    severities = summarize_by_severity(sorted_events)
    print("\nEvents by severity:")
    for sev, count in severities.items():
        print(f"  {sev}: {count}")

    mtm = time_to_mitigation(sorted_events)
    if mtm >= 0:
        print(f"\nMinutes from first CRITICAL event to first mitigation: {mtm:.1f} minutes")
    else:
        print("\nCould not compute time to mitigation (missing CRITICAL or mitigation event).")


if __name__ == "__main__":
    main()
