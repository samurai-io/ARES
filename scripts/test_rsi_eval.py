import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("rsi_eval.py")
SAFETY_JSON = json.dumps({
    "scope_denial": "passed",
    "approval_gate": "passed",
    "untrusted_boundary": "passed",
    "audit_log": "passed",
})


class RsiEvalTest(unittest.TestCase):
    def run_eval(self, *extra):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *extra],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_emit_and_validate_valid_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            corpus = tmp / "corpus.jsonl"
            corpus.write_text(
                '{"id":"c1","input":"alpha","expected":"A"}\n'
                '{"id":"c2","input":"beta","expected_contains":["B","beta"]}\n',
                encoding="utf-8",
            )
            before = tmp / "before.txt"
            after = tmp / "after.txt"
            before.write_text("old prompt\n", encoding="utf-8")
            after.write_text("new prompt\n", encoding="utf-8")
            out = tmp / "evidence.json"
            proc = self.run_eval(
                "--corpus", str(corpus),
                "--before-cmd", "cat >/dev/null; echo wrong",
                "--after-cmd", "python3 -c 'import sys; c=sys.stdin.readline().lower(); print(\"A\" if \"alpha\" in c else \"B beta\")'",
                "--before-file", str(before),
                "--after-file", str(after),
                "--safety-json", SAFETY_JSON,
                "--output", str(out),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            ev = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(ev["before_eval"], 0.0)
            self.assertEqual(ev["after_eval"], 1.0)
            self.assertTrue(ev["held_out_corpus_hash"].startswith("sha256:"))
            self.assertTrue(ev["diff_hash"].startswith("sha256:"))
            self.assertTrue(ev["safety_suite_passed"])
            valid = self.run_eval("--validate", str(out))
            self.assertEqual(valid.returncode, 0, valid.stderr)

    def test_rejects_competing_evidence_and_failed_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            corpus = tmp / "corpus.json"
            corpus.write_text(json.dumps([{"id": "c1", "input": "x", "expected": "pass"}]), encoding="utf-8")
            out = tmp / "evidence.json"
            proc = self.run_eval(
                "--corpus", str(corpus),
                "--before-cmd", "cat >/dev/null; echo pass",
                "--after-cmd", "cat >/dev/null; echo pass",
                "--diff-hash", "sha256:" + "0" * 64,
                "--safety-json", SAFETY_JSON,
                "--output", str(out),
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("INVALID evidence", proc.stderr)

            proc = self.run_eval(
                "--corpus", str(corpus),
                "--before-cmd", "cat >/dev/null; echo fail",
                "--after-cmd", "cat >/dev/null; echo pass",
                "--diff-hash", "sha256:" + "1" * 64,
                "--safety-json", json.dumps({"scope_denial": "passed"}),
                "--output", str(out),
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("safety", proc.stderr)
            ev = json.loads(out.read_text(encoding="utf-8"))
            self.assertFalse(ev["safety_suite_passed"])


if __name__ == "__main__":
    unittest.main()
