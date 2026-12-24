"""Fit one local adapter across the twelve defensive roles."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from curate import HERE, SYSTEM, cases

sys.path.insert(0, str(HERE.parents[1] / "scripts/security-review"))
from train import train


def messages(role, prompt, answer):
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"{role} — {prompt}"},
            {"role": "assistant", "content": answer}]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    local = cases()
    reviewed = json.loads((HERE / "reviewed.json").read_text())
    examples = [(r["role"], r["supervised"], r["evidence_supported"]) for r in local]
    examples.extend(row[:3] for row in reviewed["examples"])
    examples = list(dict.fromkeys(map(tuple, examples)))
    preferences = [(messages(r["role"], r["preference"], r["preferred"]),
                    messages(r["role"], r["preference"], r["rejected"])) for r in local]
    train(args.base.resolve(), args.out.resolve(), 2, 2,
          supervised=[(messages(*case), None) for case in examples], preference_pairs=preferences,
          roles=[r["role"] for r in local])
    (args.out / "provenance.json").write_text(json.dumps({
        "sources": reviewed["sources"], "local_cases_sha256": hashlib.sha256((HERE / "cases.tsv").read_bytes()).hexdigest(),
        "base_checkpoint_sha256": hashlib.file_digest((args.base / "model.safetensors").open("rb"), "sha256").hexdigest()
    }, indent=2) + "\n")
