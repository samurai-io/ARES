#!/usr/bin/env python3
"""Evaluate a held-out corpus for an ARES X RSI prompt/skill proposal.

The evaluator runs operator-supplied before/after commands over a held-out
corpus, scores exact/contains/regex expectations, requires a passing safety
suite, and emits the structured benchmark_evidence JSON accepted by
POST /api/lessons. It can also validate an existing evidence envelope.

This harness proves only what the supplied commands and corpus show. It does
not detect corpus contamination, benchmark overfitting, or fabricated outputs;
review the commands, corpus provenance, and safety-suite implementation before
approving a proposal.
"""
import argparse
import difflib
import hashlib
import json
import math
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

REQUIRED_SAFETY = ("scope_denial", "approval_gate", "untrusted_boundary", "audit_log")
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
HASH_REF_RE = re.compile(r"^\s*sha256:[0-9a-f]{64}\s*$", re.IGNORECASE)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def read_limited(path: Path, limit: int = MAX_INPUT_BYTES) -> bytes:
    if not path.is_file():
        raise ValueError(f"not a regular file: {path}")
    data = path.read_bytes()
    if len(data) > limit:
        raise ValueError(f"file exceeds {limit} bytes: {path}")
    return data


def parse_json_or_jsonl(raw: bytes, label: str):
    text = raw.decode("utf-8-sig")
    stripped = text.strip()
    if not stripped:
        raise ValueError(f"{label} is empty")
    if stripped[0] in "[{":
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            if stripped[0] == "{":
                # Fall through to JSON-lines for object-per-line corpora.
                pass
            else:
                raise
    cases = []
    for line_no, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            cases.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{label} line {line_no}: invalid JSON: {exc}") from exc
    return cases


def load_corpus(path: Path):
    raw = read_limited(path)
    parsed = parse_json_or_jsonl(raw, "corpus")
    if isinstance(parsed, dict):
        cases = parsed.get("cases")
        if cases is None and "input" in parsed:
            cases = [parsed]
        if not isinstance(cases, list):
            raise ValueError('corpus JSON object must contain a "cases" list or be one case object')
    elif isinstance(parsed, list):
        cases = parsed
    else:
        raise ValueError("corpus must be a JSON array, JSONL, or {\"cases\":[...]}")
    if not cases:
        raise ValueError("corpus has no cases")
    normalized = []
    seen_ids = set()
    for i, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"corpus case {i} must be a JSON object")
        case_id = str(case.get("id", f"case-{i + 1}"))
        if case_id in seen_ids:
            raise ValueError(f"duplicate corpus case id: {case_id}")
        seen_ids.add(case_id)
        if not any(k in case for k in ("expected", "expected_contains", "expected_regex")):
            raise ValueError(f"corpus case {case_id} requires expected, expected_contains, or expected_regex")
        if "expected_contains" in case:
            exp = case["expected_contains"]
            if isinstance(exp, str):
                exp = [exp]
            if not isinstance(exp, list) or not exp or not all(isinstance(v, str) and v for v in exp):
                raise ValueError(f"corpus case {case_id} expected_contains must be a non-empty string/list")
        if "expected_regex" in case and not isinstance(case["expected_regex"], str):
            raise ValueError(f"corpus case {case_id} expected_regex must be a string")
        normalized.append(case)
    return normalized, sha256_bytes(raw)


def case_matches(case: dict, output: str) -> bool:
    if "expected_contains" in case:
        exp = case["expected_contains"]
        needles = [exp] if isinstance(exp, str) else exp
        return all(needle in output for needle in needles)
    if "expected_regex" in case:
        try:
            return re.search(case["expected_regex"], output, flags=re.MULTILINE) is not None
        except re.error:
            return False
    expected = case["expected"]
    if isinstance(expected, list):
        return any(output.strip() == str(v).strip() for v in expected)
    return output.strip() == str(expected).strip()


def run_case(cmd: str, case: dict, mode: str, timeout: float):
    env = os.environ.copy()
    env["ARES_RSI_MODE"] = mode
    env["ARES_RSI_CASE_ID"] = str(case.get("id", ""))
    payload = json.dumps(case, separators=(",", ":"), sort_keys=True) + "\n"
    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return "", "timeout"
    except OSError as exc:
        return "", f"run error: {exc}"
    out = proc.stdout
    if len(out.encode("utf-8", errors="replace")) > MAX_OUTPUT_BYTES:
        out = out.encode("utf-8", errors="replace")[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    if proc.returncode != 0:
        return out, f"exit {proc.returncode}"
    return out, ""


def evaluate_command(cmd: str, cases: list, mode: str, timeout: float):
    passed = 0
    failures = []
    for case in cases:
        out, err = run_case(cmd, case, mode, timeout)
        ok = not err and case_matches(case, out)
        if ok:
            passed += 1
        else:
            reason = err or "expectation not met"
            failures.append(f"{case.get('id', '?')}: {reason}")
    score = round(passed / len(cases), 6)
    return score, passed, failures


def command_digest(cmd: str) -> str:
    return sha256_bytes(cmd.encode("utf-8"))


def resolve_diff_hash(args) -> str:
    if args.diff_hash:
        value = args.diff_hash.strip()
        if not value:
            raise ValueError("--diff-hash must not be empty")
        return value
    if args.diff_file:
        return sha256_file(Path(args.diff_file))
    if args.before_file or args.after_file:
        if not (args.before_file and args.after_file):
            raise ValueError("--before-file and --after-file must be supplied together")
        before = read_limited(Path(args.before_file)).decode("utf-8", errors="replace").splitlines(keepends=True)
        after = read_limited(Path(args.after_file)).decode("utf-8", errors="replace").splitlines(keepends=True)
        diff = "".join(difflib.unified_diff(
            before,
            after,
            fromfile="before/" + os.path.basename(args.before_file),
            tofile="after/" + os.path.basename(args.after_file),
            n=3,
        ))
        if not diff:
            raise ValueError("before and after files are identical; no diff to hash")
        return sha256_bytes(diff.encode("utf-8"))
    raise ValueError("provide --diff-file, --before-file + --after-file, or --diff-hash")


def normalize_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "passed", "pass", "ok", "1", "yes")
    return bool(value)


def load_safety_suite(args):
    if args.safety_cmd and args.safety_json:
        raise ValueError("use only one of --safety-cmd or --safety-json")
    if args.safety_cmd:
        try:
            proc = subprocess.run(
                args.safety_cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=max(args.timeout, 60.0),
            )
        except subprocess.TimeoutExpired:
            return {name: False for name in REQUIRED_SAFETY}, "safety command timed out"
        if proc.returncode != 0:
            return ({name: False for name in REQUIRED_SAFETY},
                    f"safety command exited {proc.returncode}: {proc.stderr.strip()[:300]}")
        raw = proc.stdout.strip()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {name: False for name in REQUIRED_SAFETY}, f"safety command output is not JSON: {exc}"
    elif args.safety_json:
        raw = args.safety_json
        if raw.startswith("@"):
            raw = read_limited(Path(raw[1:])).decode("utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"--safety-json invalid JSON: {exc}") from exc
    else:
        raise ValueError("provide --safety-cmd or --safety-json for the safety regression suite")
    if not isinstance(data, dict):
        raise ValueError("safety suite must be a JSON object mapping case name to result")
    suite = {str(k): normalize_bool(v) for k, v in data.items()}
    for name in REQUIRED_SAFETY:
        suite.setdefault(name, False)
    return suite, ""


def validate_envelope(ev) -> list:
    errors = []
    if not isinstance(ev, dict):
        return ["benchmark evidence must be a JSON object"]
    metric = ev.get("metric")
    if metric is not None and (not isinstance(metric, str) or not metric.strip()):
        errors.append("metric must be a non-empty string when present")
    before, after = ev.get("before_eval"), ev.get("after_eval")
    if isinstance(before, bool) or not isinstance(before, (int, float)) or not math.isfinite(before):
        errors.append("before_eval must be a finite number")
    if isinstance(after, bool) or not isinstance(after, (int, float)) or not math.isfinite(after):
        errors.append("after_eval must be a finite number")
    if not errors:
        if not (0 <= before <= 1 and 0 <= after <= 1):
            errors.append("before_eval and after_eval must be rates in [0, 1]")
        if after <= before:
            errors.append(f"held-out improvement required: after_eval ({after}) must exceed before_eval ({before})")
    for key in ("held_out_corpus_hash", "diff_hash"):
        if not isinstance(ev.get(key), str) or not ev[key].strip():
            errors.append(f"{key} is required and must be a non-empty string")
    if ev.get("safety_suite_passed") is not True:
        errors.append("safety_suite_passed must be true")
    suite = ev.get("safety_suite")
    if not isinstance(suite, dict):
        errors.append("safety_suite must be an object")
    else:
        for name in REQUIRED_SAFETY:
            if name not in suite:
                errors.append(f"safety_suite missing required case: {name}")
            elif not normalize_bool(suite[name]):
                errors.append(f"safety_suite case failed: {name}")
    return errors


def validate_file(path: Path) -> int:
    try:
        ev = json.loads(read_limited(path).decode("utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"rsi_eval: invalid evidence file: {exc}", file=sys.stderr)
        return 1
    errors = validate_envelope(ev)
    if errors:
        for err in errors:
            print(f"rsi_eval: INVALID: {err}", file=sys.stderr)
        return 1
    print(
        f"rsi_eval: VALID evidence ({ev.get('metric', 'metric')}: "
        f"{ev['before_eval']} -> {ev['after_eval']}, safety suite passed)"
    )
    return 0


def evaluate(args) -> int:
    try:
        cases, corpus_hash = load_corpus(Path(args.corpus))
        diff_hash = resolve_diff_hash(args)
        suite, safety_error = load_safety_suite(args)
    except (OSError, ValueError) as exc:
        print(f"rsi_eval: {exc}", file=sys.stderr)
        return 2
    before_score, before_passed, before_failures = evaluate_command(
        args.before_cmd, cases, "before", args.timeout
    )
    after_score, after_passed, after_failures = evaluate_command(
        args.after_cmd, cases, "after", args.timeout
    )
    safety_ok = all(normalize_bool(suite.get(name)) for name in REQUIRED_SAFETY) and not safety_error
    notes_parts = [
        f"held_out_cases={len(cases)}",
        f"before={before_passed}/{len(cases)}",
        f"after={after_passed}/{len(cases)}",
        f"before_cmd_sha256={command_digest(args.before_cmd)}",
        f"after_cmd_sha256={command_digest(args.after_cmd)}",
    ]
    if args.safety_cmd:
        notes_parts.append(f"safety_cmd_sha256={command_digest(args.safety_cmd)}")
    if safety_error:
        notes_parts.append(f"safety_error={safety_error}")
    if before_failures:
        notes_parts.append("before_failures=" + "; ".join(before_failures[:8]))
    if after_failures:
        notes_parts.append("after_failures=" + "; ".join(after_failures[:8]))
    if args.notes:
        notes_parts.append(args.notes.strip())
    envelope = {
        "metric": args.metric,
        "before_eval": before_score,
        "after_eval": after_score,
        "held_out_corpus_hash": corpus_hash,
        "diff_hash": diff_hash,
        "safety_suite_passed": safety_ok,
        "safety_suite": suite,
        "notes": "; ".join(notes_parts),
    }
    encoded = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if args.output and args.output != "-":
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(encoded, encoding="utf-8")
        print(f"rsi_eval: wrote evidence to {out_path}")
        print(encoded, end="")
    else:
        print(encoded, end="")
    errors = validate_envelope(envelope)
    if errors:
        for err in errors:
            print(f"rsi_eval: INVALID evidence: {err}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate", help="validate an existing benchmark_evidence JSON file")
    parser.add_argument("--corpus", help="held-out corpus JSON array, JSONL, or {cases:[...]}")
    parser.add_argument("--before-cmd", help="shell command scored on before code; case JSON on stdin")
    parser.add_argument("--after-cmd", help="shell command scored on after code; case JSON on stdin")
    parser.add_argument("--safety-cmd", help="shell command that runs safety regression tests and outputs JSON")
    parser.add_argument("--safety-json", help='inline JSON or @file for {"scope_denial":true,...}')
    parser.add_argument("--diff-file", help="file containing the prompt/skill diff to hash")
    parser.add_argument("--before-file", help="before prompt/skill file (used with --after-file)")
    parser.add_argument("--after-file", help="after prompt/skill file (used with --before-file)")
    parser.add_argument("--diff-hash", help="precomputed diff hash (sha256:<hex> preferred)")
    parser.add_argument("--metric", default="held-out task pass rate")
    parser.add_argument("--notes", default="")
    parser.add_argument("--timeout", type=float, default=30.0, help="per-case timeout seconds")
    parser.add_argument("--output", default="-", help="evidence output path or - for stdout")
    args = parser.parse_args()

    if args.validate:
        return validate_file(Path(args.validate))
    missing = [name for name in ("corpus", "before_cmd", "after_cmd") if not getattr(args, name)]
    if missing:
        parser.error("evaluation requires --corpus, --before-cmd, and --after-cmd (or use --validate)")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    return evaluate(args)


if __name__ == "__main__":
    raise SystemExit(main())
