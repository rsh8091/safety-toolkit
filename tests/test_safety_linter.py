"""Starter test for safety_linter."""

from src import safety_linter


def test_evaluate_config_risk_nonzero():
    config = {
        "service": "test",
        "authn": "none",
        "rate_limits": False,
        "alarms": [],
        "dependencies": [],
        "data_classification": "confidential",
        "has_waf": False,
    }
    result = safety_linter.evaluate_config(config)
    assert result["risk_score"] > 0
    assert result["issues"]
