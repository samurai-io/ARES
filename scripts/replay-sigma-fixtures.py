#!/usr/bin/env python3
"""Replay bounded JSON fixtures against the supported subset of a Sigma rule."""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any

import yaml


class UnsupportedRule(ValueError):
    pass


def _field_matches(event: dict[str, Any], field_expression: str, expected: Any) -> bool:
    parts = field_expression.split("|")
    field = parts[0]
    modifiers = parts[1:]
    if len(modifiers) > 1 or (
        modifiers and modifiers[0] not in {"contains", "endswith"}
    ):
        raise UnsupportedRule(
            f"Fixture replay does not support Sigma field {field_expression!r}"
        )
    actual = event.get(field)
    if actual is None:
        return False

    expected_values = expected if isinstance(expected, list) else [expected]
    actual_text = str(actual).casefold()

    def matches(value: Any) -> bool:
        value_text = str(value).casefold()
        if modifiers == ["contains"]:
            return value_text in actual_text
        if modifiers == ["endswith"]:
            return actual_text.endswith(value_text)
        return actual_text == value_text

    return any(matches(value) for value in expected_values)


def _selection_matches(event: dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_selection_matches(event, item) for item in selection)
    if not isinstance(selection, dict) or not selection:
        raise UnsupportedRule(
            "Fixture replay supports non-empty Sigma selection mappings"
        )
    return all(
        _field_matches(event, field, value) for field, value in selection.items()
    )


def _condition_matches(condition: str, selections: dict[str, bool]) -> bool:
    try:
        expression = ast.parse(condition, mode="eval").body
    except SyntaxError as exc:
        raise UnsupportedRule(
            f"Fixture replay cannot parse Sigma condition {condition!r}"
        ) from exc

    def evaluate(node: ast.AST) -> bool:
        if isinstance(node, ast.Name) and node.id in selections:
            return selections[node.id]
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            return all(evaluate(value) for value in node.values)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return any(evaluate(value) for value in node.values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not evaluate(node.operand)
        raise UnsupportedRule(
            "Fixture replay supports named selections combined with and/or/not"
        )

    return evaluate(expression)


def _rule_matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    detection = rule.get("detection")
    if not isinstance(detection, dict) or not isinstance(
        detection.get("condition"), str
    ):
        raise UnsupportedRule(
            "Sigma rule must contain detection selections and a condition"
        )
    condition = detection["condition"]
    selections = {
        name: _selection_matches(event, selection)
        for name, selection in detection.items()
        if name != "condition"
    }
    return _condition_matches(condition, selections)


def replay(fixtures_path: Path, rule_version: str) -> dict[str, Any]:
    fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
    repository_root = Path(__file__).resolve().parents[1]
    rule_path = (repository_root / fixtures["rule_file"]).resolve()
    if repository_root not in rule_path.parents or not rule_path.is_file():
        raise ValueError(
            "Fixture rule path must resolve to a file inside detections/sigma"
        )
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
        raise ValueError("Sigma rule needs a stable id")
    techniques = sorted(
        {
            tag.removeprefix("attack.").upper()
            for tag in rule.get("tags", [])
            if isinstance(tag, str) and tag.lower().startswith("attack.t")
        }
    )
    if not techniques:
        raise ValueError("Sigma rule must map to at least one ATT&CK technique")

    results = []
    mismatches = []
    for case in fixtures.get("cases", []):
        actual = _rule_matches(rule, case["event"])
        expected = bool(case["expected_detection"])
        result = {
            "case_id": case["name"],
            "classification": case["classification"],
            "expected_detection": expected,
            "detection_generated": actual,
            "passed": actual == expected,
        }
        results.append(result)
        if actual != expected:
            mismatches.append(case["name"])

    report = {
        "rule_id": rule["id"],
        "rule_title": rule.get("title", ""),
        "rule_version": rule_version,
        "technique_ids": techniques,
        "source": "safe_synthetic_fixture_replay",
        "events_evaluated": len(results),
        "detections_generated": sum(item["detection_generated"] for item in results),
        "false_positives": sum(
            item["detection_generated"]
            and item["classification"] == "known_false_positive"
            for item in results
        ),
        "false_negatives": sum(
            not item["detection_generated"] and item["classification"] == "positive"
            for item in results
        ),
        "passed": not mismatches,
        "cases": results,
    }
    if not results:
        raise ValueError("Fixture set contains no cases")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=Path("detections/replay/starter-rule-events.json"),
    )
    parser.add_argument(
        "--rule-version", required=True, help="Git commit or release tag"
    )
    parser.add_argument("--report-out", type=Path)
    args = parser.parse_args()

    try:
        report = replay(args.fixtures, args.rule_version)
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        print(f"Sigma fixture replay failed: {exc}", file=sys.stderr)
        return 2

    output = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out:
        args.report_out.write_text(output, encoding="utf-8")
    print(output, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
