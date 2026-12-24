"""Evaluate only held-out role prompts, never used as training inputs."""
import csv
import json
import re
import sys
from model import MODEL, generate

rows = list(csv.DictReader(sys.stdin, delimiter="\t"))
results = []
for row in rows:
    try:
        answer = generate(row["role"], row["evaluation"])
    except (OSError, ValueError, KeyError) as exc:
        answer = ""
    results.append({"role":row["role"],"question":row["evaluation"],"answer":answer,
                    "concept_match":bool(re.search(row["required_concept"],answer,re.I))})
    print(row["role"], "complete" if answer else "incomplete", file=sys.stderr,flush=True)
print(json.dumps({"model":MODEL,"held_out":len(rows),"completed":sum(bool(r["answer"]) for r in results),
                  "concept_matches":sum(r["concept_match"] for r in results),"responses":results},indent=2))
