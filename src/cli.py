"""Top-level CLI wrapper for the safety toolkit."""

import argparse

from . import log_scanner, safety_linter, telemetry_investigator


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safety Toolkit CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    log_parser = subparsers.add_parser("log-scan", help="Scan logs for severities and unsafe patterns.")
    log_parser.add_argument("--file", required=True, help="Path to log file.")
    log_parser.add_argument("--severity", default=None, help="Optional severity filter.")
    log_parser.add_argument(
        "--show-unsafe",
        action="store_true",
        help="Show lines with potential unsafe patterns.",
    )
    log_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of matching lines to print (default: 20)."
    )

    lint_parser = subparsers.add_parser("lint", help="Evaluate a service config for safety controls.")
    lint_parser.add_argument("--config", required=True, help="Path to JSON config file.")

    inv_parser = subparsers.add_parser("investigate", help="Analyze incident events or telemetry.")
    inv_parser.add_argument("--events", required=True, help="Path to JSON file with events.")

    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.command == "log-scan":
        lines = list(log_scanner.read_log_lines(args.file))
        print(f"Scanned {len(lines)} lines from {args.file}.")
        counts = log_scanner.count_severities(lines)
        print("\nSeverity counts:")
        for sev, count in counts.items():
            print(f"  {sev}: {count}")

        if args.severity:
            filtered = log_scanner.filter_by_severity(lines, args.severity)
            print(f"\nLines with severity '{args.severity}': {len(filtered)}")
            for line in filtered[: args.limit]:
                print(f"  {line}")
            if len(filtered) > args.limit:
                print("  ... (output truncated)")

        if args.show_unsafe:
            suspicious = log_scanner.find_unsafe_patterns(lines)
            print(f"\nLines with potential unsafe patterns: {len(suspicious)}")
            for line_no, text in suspicious:
                print(f"  Line {line_no}: {text}")

    elif args.command == "lint":
        config = safety_linter.load_config(args.config)
        result = safety_linter.evaluate_config(config)
        safety_linter.print_report(result)

    elif args.command == "investigate":
        events = telemetry_investigator.load_events(args.events)
        sorted_events = telemetry_investigator.sort_events(events)
        telemetry_investigator.print_timeline(sorted_events)
        severities = telemetry_investigator.summarize_by_severity(sorted_events)
        print("\nEvents by severity:")
        for sev, count in severities.items():
            print(f"  {sev}: {count}")
        mtm = telemetry_investigator.time_to_mitigation(sorted_events)
        if mtm >= 0:
            print(f"\nMinutes from first CRITICAL event to first mitigation: {mtm:.1f} minutes")
        else:
            print("\nCould not compute time to mitigation (missing CRITICAL or mitigation event).")


if __name__ == "__main__":
    main()
