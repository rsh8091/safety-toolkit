"""
Log Scanner

This module provides functions to scan log files for:
- Specific severities (e.g., ERROR, WARNING, CRITICAL)
- Simple unsafe patterns (e.g., 'password', 'token', 'secret')

It also includes a command-line interface so you can run it as:

    python -m src.log_scanner --file examples/sample_logs.log --severity ERROR

TODO:
- Add support for time window filtering.
- Add ability to scan for custom patterns.
"""

import argparse
import re
from collections import Counter
from typing import Iterable, List, Tuple


def read_log_lines(file_path: str) -> Iterable[str]:
    """Yield lines from the given log file."""
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            yield line.rstrip("\n")


def filter_by_severity(lines: Iterable[str], severity: str) -> List[str]:
    """Return lines that contain the given severity string."""
    severity_upper = severity.upper()
    return [line for line in lines if severity_upper in line.upper()]


def count_severities(lines: Iterable[str]) -> Counter:
    """Count log lines by severity tokens."""
    counter = Counter()
    for line in lines:
        upper = line.upper()
        if "CRITICAL" in upper or "FATAL" in upper:
            counter["CRITICAL"] += 1
        elif "ERROR" in upper:
            counter["ERROR"] += 1
        elif "WARN" in upper:
            counter["WARN"] += 1
        elif "INFO" in upper:
            counter["INFO"] += 1
        else:
            counter["OTHER"] += 1
    return counter


def find_unsafe_patterns(lines: Iterable[str]) -> List[Tuple[int, str]]:
    """Look for very simple "unsafe" patterns in log lines."""
    patterns = re.compile(r"(password|secret|token|api_key|apikey)", re.IGNORECASE)
    results: List[Tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        if patterns.search(line):
            results.append((idx, line))
    return results


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan log files for severities and unsafe patterns.")
    parser.add_argument("--file", required=True, help="Path to the log file to scan.")
    parser.add_argument("--severity", default=None, help="Optional severity to filter on (e.g. ERROR, WARN, INFO).")
    parser.add_argument(
        "--show-unsafe",
        action="store_true",
        help="If set, show lines that potentially contain unsafe patterns (passwords, tokens, etc.).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of matching lines to print for the severity filter (default: 20)."
    )
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    lines = list(read_log_lines(args.file))
    print(f"Scanned {len(lines)} lines from {args.file}.")

    counts = count_severities(lines)
    print("\nSeverity counts:")
    for sev, count in counts.items():
        print(f"  {sev}: {count}")

    if args.severity:
        filtered = filter_by_severity(lines, args.severity)
        print(f"\nLines with severity '{args.severity}': {len(filtered)}")
        for line in filtered[: args.limit]:
            print(f"  {line}")
        if len(filtered) > args.limit:
            print("  ... (output truncated)")

    if args.show_unsafe:
        suspicious = find_unsafe_patterns(lines)
        print(f"\nLines with potential unsafe patterns: {len(suspicious)}")
        for line_no, text in suspicious:
            print(f"  Line {line_no}: {text}")


if __name__ == "__main__":
    main()
