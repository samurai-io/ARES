"""Import the completed fine-tune under its own name in local Ollama."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from corpus import ROOT, SYSTEM
from review import MODEL, docker_address


def install(run, address):
    merged = run / "merged"
    if not (merged / "model.safetensors").is_file() or not (run / "training.json").is_file():
        raise ValueError("Expected a completed local security review run")
    env = dict(os.environ, OLLAMA_HOST=f"http://{address}:11434", NO_PROXY="*", no_proxy="*")
    models = subprocess.check_output(["ollama", "list"], env=env, text=True)
    if any(line.split()[:1] == [MODEL] for line in models.splitlines()):
        raise ValueError(f"{MODEL} already exists. Leaving it unchanged.")
    with tempfile.TemporaryDirectory(dir=run) as staging:
        folder = Path(staging)
        for path in merged.iterdir():
            if path.is_file() and path.suffix in (".safetensors", ".json", ".txt", ".jinja"):
                os.link(path, folder / path.name)
        # Keep the original checkpoint's configuration schema for the importer.
        adapter = json.loads((run / "adapter" / "adapter_config.json").read_text())
        base = Path(adapter["base_model_name_or_path"])
        if (base / "config.json").is_file():
            (folder / "config.json").unlink()
            os.link(base / "config.json", folder / "config.json")
        (folder / "Modelfile").write_text(
            f'FROM .\nSYSTEM """{SYSTEM}"""\n'
            'PARAMETER num_ctx 4096\nPARAMETER num_predict 512\nPARAMETER temperature 0.1\n'
        )
        subprocess.run(["ollama", "create", MODEL, "-q", "q8_0"], cwd=folder, env=env, check=True)
    subprocess.run(["ollama", "show", MODEL], env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, default=ROOT / "data" / "security-review")
    parser.add_argument("--localhost", action="store_true", help="use loopback instead of ARES Docker")
    args = parser.parse_args()
    try:
        install(args.run.resolve(), "127.0.0.1" if args.localhost else docker_address())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Import failed. {exc}\n")
