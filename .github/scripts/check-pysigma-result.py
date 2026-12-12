"""Require the independent oracle to execute, not merely a successful go test exit."""
import json
import sys

tests = ("TestPySigmaCorrelationGenerateDifferential", "TestPySigmaBinaryWildcardDifferential", "TestPySigmaModifierCaseDifferential", "TestPySigmaModifierResultTypeDifferential", "TestPySigmaConditionStructuralDifferential")
events = [json.loads(line) for line in sys.stdin if line.strip()]
outcomes = {test: [event["Action"] for event in events
                   if event.get("Test") == test and event["Action"] in ("pass", "fail", "skip")]
            for test in tests}
if any(result != ["pass"] for result in outcomes.values()) or any(
        event["Action"] in ("fail", "skip") for event in events):
    sys.exit(f"pySigma oracles must run and pass without skips; outcomes: {outcomes}")
print("Pinned pySigma differential oracles executed and passed without skips.")
