"""Require the independent oracle to execute, not merely a successful go test exit."""
import json
import sys

test = "TestPySigmaCorrelationGenerateDifferential"
events = [json.loads(line) for line in sys.stdin if line.strip()]
outcomes = [event["Action"] for event in events
            if event.get("Test") == test and event["Action"] in ("pass", "fail", "skip")]
if outcomes != ["pass"] or any(event["Action"] in ("fail", "skip") for event in events):
    sys.exit(f"pySigma oracle must run and pass without skips; outcomes: {outcomes}")
print("Pinned pySigma differential oracle executed and passed without skips.")
