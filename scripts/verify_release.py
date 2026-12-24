#!/usr/bin/env python3
"""Verify a release directory's checksums, SBOM, and provenance statement."""
import argparse
import hashlib
import json
import os
import sys


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg: str) -> None:
    print(f"verify-release: FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", required=True, help="Release directory")
    args = parser.parse_args()
    dist = os.path.abspath(args.dist)
    sums_path = os.path.join(dist, "SHA256SUMS")
    if not os.path.isfile(sums_path):
        fail("missing SHA256SUMS")
    seen = {}
    with open(sums_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                fail(f"malformed checksum line: {line!r}")
            digest, rel = parts[0].lower(), parts[1].lstrip("*")
            full = os.path.join(dist, rel)
            if not os.path.isfile(full):
                fail(f"checksummed file missing: {rel}")
            actual = sha256_file(full)
            if actual != digest:
                fail(f"checksum mismatch for {rel}: expected {digest}, got {actual}")
            seen[rel] = digest
    if not seen:
        fail("SHA256SUMS is empty")

    sbom_path = os.path.join(dist, "sbom.cdx.json")
    if not os.path.isfile(sbom_path):
        fail("missing sbom.cdx.json")
    with open(sbom_path, encoding="utf-8") as fh:
        bom = json.load(fh)
    if bom.get("bomFormat") != "CycloneDX" or not str(bom.get("specVersion", "")).startswith("1."):
        fail("SBOM is not CycloneDX 1.x")
    if not bom.get("components"):
        fail("SBOM has no components")
    root_ref = bom.get("metadata", {}).get("component", {}).get("bom-ref")
    deps = bom.get("dependencies") or []
    if not any(d.get("ref") == root_ref and d.get("dependsOn") for d in deps):
        fail("SBOM root dependency list is missing")

    prov_path = os.path.join(dist, "provenance.intoto.jsonl")
    if not os.path.isfile(prov_path):
        fail("missing provenance.intoto.jsonl")
    with open(prov_path, encoding="utf-8") as fh:
        statement = json.loads(fh.read().strip())
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        fail("provenance statement has unexpected _type")
    if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
        fail("provenance statement has unexpected predicateType")
    subjects = statement.get("subject") or []
    if not subjects:
        fail("provenance statement has no subjects")
    for subj in subjects:
        name = subj.get("name", "")
        digest = (subj.get("digest") or {}).get("sha256", "")
        full = os.path.join(dist, name)
        if not os.path.isfile(full):
            fail(f"provenance subject missing: {name}")
        if sha256_file(full) != digest:
            fail(f"provenance digest mismatch for {name}")
        if name not in seen:
            fail(f"provenance subject not listed in SHA256SUMS: {name}")
    binary_subjects = [s for s in subjects if s["name"].startswith("bin/")]
    if not binary_subjects:
        fail("provenance statement does not cover any bin/ artifact")
    print(f"verify-release: OK ({len(seen)} checksummed files, {len(bom['components'])} SBOM components, {len(subjects)} provenance subjects)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
