"""Bounded JSON bridge to an explicitly supplied, pinned local pySigma checkout."""
import importlib.metadata
import base64
import json
from pathlib import Path
import subprocess
import sys

REVISION = "2b8f7ede906e3037c98c8b2e4b850c5a98d900a3"
MAX_INPUT = 1024 * 1024
MAX_CASES = 512


def git(reference, *args):
    return subprocess.run(
        ["git", "-C", str(reference), *args],
        check=True, capture_output=True, text=True, timeout=5,
    ).stdout.strip()


def structural_tree(node):
    """Normalize associative/commutative groups without erasing NOT scope.

    This bounded oracle supports only the literal string fixture vocabulary;
    unknown node/value kinds fail loudly instead of silently comparing reprs.
    """
    from sigma.conditions import (ConditionAND, ConditionOR, ConditionNOT,
                                  ConditionFieldEqualsValueExpression,
                                  ConditionValueExpression)
    from sigma.types import SigmaString
    if type(node) in (ConditionFieldEqualsValueExpression, ConditionValueExpression):
        if type(node.value) is not SigmaString or any(type(part) is not str for part in node.value.s):
            raise ValueError(f"unsupported structural oracle value {type(node.value)}")
        field = node.field if type(node) is ConditionFieldEqualsValueExpression else ""
        return json.dumps(["eq", field, str(node.value)], separators=(",", ":"), ensure_ascii=False)
    operators = {ConditionAND: "and", ConditionOR: "or", ConditionNOT: "not"}
    op = operators.get(type(node))
    if op is None:
        raise ValueError(f"unsupported structural oracle node {type(node)}")
    children = []
    def append_child(child):
        if op in ("and", "or") and type(child) is type(node):
            for nested in child.args:
                append_child(nested)
        else:
            children.append(structural_tree(child))
    for child in node.args:
        append_child(child)
    if len(children) == 1 and op != "not":
        return children[0]
    return op + "(" + ",".join(sorted(children)) + ")"


def keyword_only(detection):
    """Use pySigma's field-less item contract across nested detection groups."""
    from sigma.rule.detection import SigmaDetection, SigmaDetectionItem
    if type(detection) is SigmaDetectionItem:
        return detection.is_keyword()
    if type(detection) is SigmaDetection:
        return bool(detection.detection_items) and all(keyword_only(item) for item in detection.detection_items)
    raise ValueError(f"unsupported keyword-shape oracle node {type(detection)}")


def main():
    if sys.version_info < (3, 11):
        raise ValueError("pySigma reference requires Python 3.11 or newer")
    if len(sys.argv) != 2:
        raise ValueError("expected local pySigma checkout path")
    reference = Path(sys.argv[1]).resolve()
    if Path(git(reference, "rev-parse", "--show-toplevel")).resolve() != reference:
        raise ValueError("reference path must be the pySigma checkout root")
    actual = git(reference, "rev-parse", "HEAD")
    if actual != REVISION:
        raise ValueError(f"pySigma revision {actual}; expected {REVISION}")
    if git(reference, "status", "--porcelain", "--untracked-files=all", "--", "sigma"):
        raise ValueError("pySigma sigma/ source must be clean, including untracked files")
    requirements = Path(__file__).with_name("requirements.txt")
    for line in requirements.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        name, expected = line.split("==")
        actual = importlib.metadata.version(name)
        if actual != expected:
            raise ValueError(f"{name} {actual}; expected {expected}; install {requirements}")

    sys.path.insert(0, str(reference))
    from sigma.collection import SigmaCollection
    from sigma.correlations import SigmaCorrelationRule
    import sigma.collection
    if Path(sigma.collection.__file__).resolve() != reference / "sigma" / "collection.py":
        raise ValueError("imported pySigma from a different checkout")

    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("reference input exceeds 1 MiB")
    cases = json.loads(raw)
    if not isinstance(cases, list) or not 0 < len(cases) <= MAX_CASES:
        raise ValueError("reference requires 1..512 cases")
    results = []
    for case in cases:
        if case.get("modifier_result_types"):
            # Parse complete rules with collected diagnostics, never mock a modifier.
            from sigma.exceptions import SigmaError
            collection = SigmaCollection.from_dicts(case["documents"], collect_errors=True)
            diagnostics = list(collection.errors)
            # Condition parsing is lazy. Force it for successfully parsed rules.
            if not diagnostics:
                for rule in collection.rules:
                    for condition in rule.detection.parsed_condition:
                        try:
                            _ = condition.parsed
                        except SigmaError as error:
                            diagnostics.append(error)
            results.append({"name": case["name"], "accepted": not diagnostics,
                            "diagnostics": sorted(type(error).__name__ for error in diagnostics)})
            continue
        if case.get("structural"):
            # Accessing .parsed is essential: constructing a collection alone
            # leaves condition syntax and identifier resolution lazy.
            from sigma.exceptions import SigmaError
            try:
                collection = SigmaCollection.from_dicts(case["documents"])
                from sigma.conditions import ConditionOR
                parsed = [condition.parsed for rule in collection.rules
                          for condition in rule.detection.parsed_condition]
                # A condition list produces independent queries linked by OR.
                trees = [structural_tree(ConditionOR(parsed))]
                result = {"name": case["name"], "accepted": True, "trees": trees}
                if case.get("keyword_shapes"):
                    if len(collection.rules) != 1:
                        raise ValueError("keyword-shape cases require one detection rule")
                    result["keywords"] = {name: keyword_only(detection) for name, detection
                                          in collection.rules[0].detection.detections.items()}
                results.append(result)
            except SigmaError:
                results.append({"name": case["name"], "accepted": False, "trees": []})
            continue
        collection = SigmaCollection.from_dicts(case["documents"], collect_filters=case.get("collect_filters", False))
        if case.get("case_order"):
            from sigma.types import SigmaCasedString, SigmaExpansion
            item = collection.rules[0].detection.detections["sel"].detection_items[0]
            def casesensitive(value):
                if isinstance(value, SigmaExpansion):
                    return [isinstance(part, SigmaCasedString) for part in value.values]
                return [isinstance(value, SigmaCasedString)]
            results.append({"name": case["name"], "cased": [flag for value in item.value for flag in casesensitive(value)]})
            continue
        if case.get("binary"):
            from sigma.types import SpecialChars
            rule = collection.rules[0]
            item = rule.detection.detections["sel"].detection_items[0]
            tokens = []
            for part in item.value[0].s:
                if isinstance(part, str):
                    data = part.encode("utf-8")
                    if part.startswith("\ufeff") and "utf16" in case["mods"].split("|"):
                        data = b"\xff\xfe" + data[3:]
                    tokens.append({"kind": "literal", "base64": base64.b64encode(data).decode()})
                else:
                    tokens.append({"kind": "star" if part == SpecialChars.WILDCARD_MULTI else "any"})
            results.append({"name": case["name"], "tokens": tokens})
            continue
        output = list(collection.get_output_rules())
        result = {
            "name": case["name"],
            "rules": sorted(r.name for r in output if not isinstance(r, SigmaCorrelationRule)),
            "correlations": sorted(r.name for r in output if isinstance(r, SigmaCorrelationRule)),
            "detections": sorted(r.name for r in collection.rules if not isinstance(r, SigmaCorrelationRule)),
        }
        if case.get("collect_filters"):
            result["filter_sources"] = [f.logsource.to_dict() for f in collection.filters]
        results.append(result)
    json.dump(results, sys.stdout, separators=(",", ":"))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"pySigma reference failed: {error}", file=sys.stderr)
        sys.exit(1)
