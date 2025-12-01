"""
Safety Linter

Evaluate a simple JSON configuration that describes a service's
safety-related attributes, and report potential risks.
"""

import argparse
import json
from typing import Any, Dict, List


def load_config(path: str) -> Dict[str, Any]:
    """Load a JSON configuration file."""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def evaluate_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate the configuration and return findings."""
    issues: List[str] = []
    risk_score = 0

    service_name = config.get("service", "<unknown service>")
    authn = config.get("authn", "none")
    rate_limits = config.get("rate_limits", False)
    alarms = config.get("alarms", [])
    data_classification = config.get("data_classification", "unknown")
    has_waf = config.get("has_waf", False)
    dependency_count = len(config.get("dependencies", []))

    # Authentication checks
    if authn in ("none", "anonymous"):
        issues.append("Service has no authentication configured.")
        risk_score += 30

    # Rate limiting checks
    if not rate_limits:
        issues.append("Service has no rate limits configured.")
        risk_score += 20

    # Alarm checks
    if not alarms:
        issues.append("Service has no alarms configured.")
        risk_score += 20

    # Data classification checks (simple example)
    if data_classification.lower() in ("confidential", "pii", "payment"):
        if authn in ("none", "anonymous"):
            issues.append("Sensitive data without strong authentication.")
            risk_score += 20
        if not alarms:
            issues.append("Sensitive data without alarms configured.")
            risk_score += 10

    # WAF check for sensitive data
    if data_classification.lower() in ("confidential", "pii", "payment") and not has_waf:
        issues.append("Sensitive data without a web application firewall (WAF)."),
        risk_score += 10

    # Blast radius / dependencies
    if dependency_count > 5:
        issues.append("Service has a high number of dependencies (large blast radius)."),
        risk_score += 10

    risk_score = max(0, min(100, risk_score))

    return {
        "service": service_name,
        "issues": issues,
        "risk_score": risk_score,
    }


def print_report(result: Dict[str, Any]) -> None:
    """Print a human-readable report based on evaluation results."""
    print(f"Safety report for service: {result.get('service')}")
    print(f"Risk score: {result.get('risk_score')} / 100")

    issues = result.get("issues", [])
    if not issues:
        print("No issues detected based on current rules.")
    else:
        print("Issues:")
        for issue in issues:
            print(f"  - {issue}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate a service configuration for safety controls.")
    parser.add_argument("--config", required=True, help="Path to JSON config file to evaluate.")
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    config = load_config(args.config)
    result = evaluate_config(config)
    print_report(result)


if __name__ == "__main__":
    main()
