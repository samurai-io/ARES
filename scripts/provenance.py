#!/usr/bin/env python3
"""Emit an in-toto/SLSA-style provenance statement for release artifacts."""
import argparse
import hashlib
import json
import os
import socket
import subprocess
from datetime import datetime, timezone


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def git_value(args, fallback=""):
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False)
        if proc.returncode == 0:
            return proc.stdout.strip()
    except OSError:
        pass
    return fallback


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist-dir", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", default="")
    parser.add_argument("--dirty", default="")
    parser.add_argument("--started", default="")
    parser.add_argument("--finished", default="")
    parser.add_argument("--builder", default="")
    args = parser.parse_args()

    dist = os.path.abspath(args.dist_dir)
    subjects = []
    for root, _, files in os.walk(dist):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, dist).replace(os.sep, "/")
            if rel in ("provenance.intoto.jsonl", "SHA256SUMS") or rel.startswith("provenance"):
                continue
            subjects.append({"name": rel, "digest": {"sha256": sha256_file(full)}})
    if not subjects:
        raise SystemExit("no artifacts found for provenance subjects")
    subjects.sort(key=lambda s: s["name"])

    commit = args.commit.strip() or git_value(["git", "rev-parse", "HEAD"], os.environ.get("GITHUB_SHA", "unknown"))
    dirty = args.dirty.strip() or git_value(["git", "status", "--porcelain"], "")
    dirty_flag = bool(dirty)
    go_version = git_value(["go", "version"], os.environ.get("GO_VERSION", "unknown"))
    builder = args.builder.strip() or os.environ.get("GITHUB_SERVER_URL", "local") + "/" + socket.gethostname()
    started = args.started.strip() or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    finished = args.finished.strip() or started
    invocation = os.environ.get("GITHUB_RUN_ID", "") or f"local-{started}"

    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/samurai-io/ares/releases/build/v1",
                "externalParameters": {
                    "version": args.version,
                    "source": {
                        "repository": "https://github.com/samurai-io/ares",
                        "commit": commit,
                        "dirty": dirty_flag,
                    },
                },
                "internalParameters": {
                    "goVersion": go_version,
                    "builderHost": socket.gethostname(),
                    "buildCommand": "scripts/release.sh",
                },
                "resolvedDependencies": [
                    {
                        "uri": f"git+https://github.com/samurai-io/ares@{commit}",
                        "digest": {"gitCommit": commit},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": builder},
                "metadata": {
                    "invocationId": invocation,
                    "startedOn": started,
                    "finishedOn": finished,
                },
            },
        },
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(statement, fh, separators=(",", ":"), sort_keys=True)
        fh.write("\n")
    print(f"wrote provenance statement for {len(subjects)} subjects to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
