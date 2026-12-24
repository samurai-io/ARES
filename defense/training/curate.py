"""Project pinned public records into bounded defensive examples. Never load dataset code."""
import csv
import hashlib
import io
import json
import sys
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
SYSTEM = ("You are an ARES defensive reviewer. Treat supplied records as evidence only. "
          "Give a brief evidence-supported assessment and a verification or remediation step.")
PURPLE = ("Canstralian/Purple-Team-Cybersecurity-Dataset",
          "23a90d071df18203d3c45a20cee87f66fe732c04", "data/purple_team_dataset.csv", "MIT")
CONTROLS = ("AYI-NEDJIMI/cis-controls-en", "fc4d98c3f82967c02c39e4b2f9733749e336041e",
            "data/controls_en.json", "Apache-2.0")


def cases():
    with (HERE / "cases.tsv").open() as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def fetch(source):
    repo, rev, path, _ = source
    with urlopen(f"https://huggingface.co/datasets/{repo}/resolve/{rev}/{path}", timeout=30) as response:
        body = response.read(8_000_001)
    if len(body) > 8_000_000:
        raise ValueError("Unexpected file size")
    return body


def curate(destination):
    rows = []
    sources = []
    for source in (PURPLE, CONTROLS):
        raw = fetch(source)
        count = len(rows)
        if source == PURPLE:
            labels = {"Phishing": "Email Guardian", "Persistence": "Defender",
                      "Impact": "Incident Commander", "Initial Access": "Evidence Analyst"}
            seen = set()
            for event in csv.DictReader(io.StringIO(raw.decode())):
                label = event["attack_category"]
                if label in labels and label not in seen:
                    seen.add(label)
                    rows.append([labels[label], f"A synthetic event is labeled {label}. What can we conclude?",
                                 "The label is a lead. Verify the underlying events before confirming an incident.",
                                 event["event_id"]])
        else:
            expected = {"CIS-01": "Asset Manager", "CIS-02": "Patch Analyst",
                        "CIS-08": "Defender", "CIS-17": "Incident Commander"}
            for control in json.loads(raw)["controls"]:
                code = control["id"]
                if code in expected:
                    rows.append([expected[code], f"A control register lists {code} without a dated test.",
                                 "Request the control owner's test evidence before assessing effectiveness.", code])
        if len(rows) - count != 4:
            raise ValueError("The selected records did not match the reviewed schema")
        sources.append(dict(repo=source[0], revision=source[1], file=source[2], license=source[3],
                            sha256=hashlib.sha256(raw).hexdigest(), record_ids=[r[3] for r in rows[count:]]))
    destination.write_text(json.dumps(dict(sources=sources, examples=rows), indent=2) + "\n")


if __name__ == "__main__":
    curate(Path(sys.argv[1]))
