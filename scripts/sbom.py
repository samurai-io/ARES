#!/usr/bin/env python3
"""Generate a CycloneDX 1.4 SBOM from the Go module graph.

Uses `go list -m -json all` (the real resolved module graph) rather than a
hand-maintained dependency list. Output is deterministic (sorted components)
apart from the serial number and timestamp.
"""
import argparse
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone


def go_modules(cwd: str):
    proc = subprocess.run(
        ["go", "list", "-m", "-json", "all"],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"go list -m -json all failed with exit code {proc.returncode}")
    decoder = json.JSONDecoder()
    text = proc.stdout
    idx = 0
    modules = []
    while idx < len(text):
        while idx < len(text) and text[idx].isspace():
            idx += 1
        if idx >= len(text):
            break
        obj, end = decoder.raw_decode(text, idx)
        modules.append(obj)
        idx = end
    return modules


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Output CycloneDX JSON path")
    parser.add_argument("--version", default="", help="Release version label for the root component")
    parser.add_argument("--module-dir", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args = parser.parse_args()

    modules = go_modules(args.module_dir)
    if not modules:
        raise SystemExit("no Go modules resolved")

    root = next((m for m in modules if m.get("Main")), modules[0])
    root_version = args.version.strip() or root.get("Version") or "devel"
    components = []
    root_go_version = root.get("GoVersion", "")
    for mod in sorted(modules, key=lambda m: m.get("Path", "")):
        if mod.get("Main"):
            continue
        path = mod.get("Path") or ""
        version = mod.get("Version") or ""
        if not path:
            continue
        comp = {
            "type": "library",
            "bom-ref": f"pkg:golang/{path}@{version}",
            "name": path,
            "version": version or "unknown",
            "purl": f"pkg:golang/{path}@{version}",
            "scope": "optional" if mod.get("Indirect") else "required",
        }
        props = []
        if mod.get("Sum"):
            props.append({"name": "go:sum", "value": mod["Sum"]})
        if mod.get("GoModSum"):
            props.append({"name": "go:mod_sum", "value": mod["GoModSum"]})
        if mod.get("Indirect"):
            props.append({"name": "go:indirect", "value": "true"})
        if props:
            comp["properties"] = props
        components.append(comp)

    if not components:
        raise SystemExit("no dependency modules found in SBOM generation")

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "ARES X",
                    "name": "ares-sbom",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": f"pkg:golang/{root.get('Path', 'github.com/samurai-io/ares')}@{root_version}",
                "name": root.get("Path", "github.com/samurai-io/ares"),
                "version": root_version,
                "purl": f"pkg:golang/{root.get('Path', 'github.com/samurai-io/ares')}@{root_version}",
                "properties": (
                    [{"name": "go:version", "value": root_go_version}] if root_go_version else []
                ),
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": f"pkg:golang/{root.get('Path', 'github.com/samurai-io/ares')}@{root_version}",
                "dependsOn": [c["bom-ref"] for c in components],
            }
        ],
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote CycloneDX SBOM with {len(components)} components to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
