"""Run a read-only ARES review using the local, fine-tuned Ollama model."""
import argparse
import http.client
import ipaddress
import json
import subprocess
import sys
from pathlib import Path

from corpus import CASES, ROOT, SKILLS, SYSTEM, TOOLS
from evidence import SOURCES, read_export

MODEL = "ares-security-review:0.6b"


def docker_address():
    container = subprocess.check_output([
        "docker", "ps", "-q", "--filter", "label=com.docker.compose.project=ares-defense",
        "--filter", "label=com.docker.compose.service=model",
    ], text=True, timeout=10).strip()
    if not container:
        raise ValueError("Start the defense workspace or use --localhost")
    ip = subprocess.check_output([
        "docker", "inspect", "--type", "container", "--format",
        '{{with index .NetworkSettings.Networks "ares-defense_default"}}{{.IPAddress}}{{end}}', container,
    ], text=True, timeout=10).strip()
    address = ipaddress.IPv4Address(ip)
    if not address.is_private or address.is_unspecified:
        raise ValueError("Expected an internal Ollama address")
    return str(address)


def chat(address, messages, *, select=False):
    payload = {
        "model": MODEL, "stream": False, "think": False, "messages": messages,
        "options": {"temperature": 0, "num_predict": 72 if select else 240, "num_ctx": 4096},
    }
    if select:
        payload["tools"] = TOOLS
    # Bypass ambient proxies and never follow a redirect with the evidence.
    conn = http.client.HTTPConnection(address, 11434, timeout=180)
    try:
        conn.request("POST", "/api/chat", json.dumps(payload), {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Local Ollama returned HTTP {response.status}. Check that {MODEL} is installed.")
        data = json.loads(response.read())
    finally:
        conn.close()
    if not isinstance(data.get("message"), dict):
        raise RuntimeError("Ollama did not return a chat message")
    if not select and data.get("done_reason") == "length":
        raise RuntimeError("The draft exceeded the response limit. Try a shorter, focused question.")
    return data["message"]


def select_guide(message, expected):
    calls = message.get("tool_calls")
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        return False
    fn = calls[0].get("function")
    return (isinstance(fn, dict) and fn.get("name") == "Skill"
            and fn.get("arguments") == {"name": expected} and expected in SKILLS)


def read_guide(name):
    if name not in SKILLS:
        raise ValueError("Unknown review guide")
    path = ROOT / "skills" / name / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    header, separator, body = text.partition("\n---\n")
    if not separator or f"name: {name}" not in header.splitlines() or not body.strip():
        raise ValueError(f"Invalid review guide {name}")
    return body.strip()


def review(role, question, address, summary=None):
    if role not in CASES:
        raise ValueError("Select one of the six review roles")
    question = question.strip()
    if not question or len(question.encode()) > 2000:
        raise ValueError("Provide a redacted question or excerpt of 1 to 2000 UTF-8 bytes")
    if any(tag in question for tag in ("<|", "<tool_call>", "<tool_response>")):
        raise ValueError("Remove chat template markers from the excerpt")
    name = f"review-{role}"
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": CASES[role]["role"] + " — " + question}]
    proposed = chat(address, messages, select=True)
    selected = select_guide(proposed, name)
    # Never dispatch an arbitrary function, path, argument, or tool return.
    # A bad selection falls back to the user's explicit role.
    guide = read_guide(name)
    if summary is not None:
        guide += "\nCounts from the supplied export (rows, not distinct incidents)\n" + json.dumps(summary)
    if selected:
        messages.extend([
            {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "Skill", "arguments": {"name": name}}}
            ]},
            {"role": "tool", "tool_name": "Skill", "content": f'Skill "{name}" loaded.\n{guide}'},
        ])
    else:
        messages[0]["content"] += "\nThe requested guide is already loaded.\n" + guide
    result = chat(address, messages)
    text = result.get("content", "").strip()
    if result.get("tool_calls") or not text or "<tool_call>" in text:
        raise RuntimeError("No final assessment was returned. No further tools were called.")
    return name, selected, text


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=CASES)
    parser.add_argument("question", nargs="?", help="redacted question and evidence, or read from stdin")
    parser.add_argument("--export", type=Path, help="optional saved JSON or Suricata EVE export")
    parser.add_argument("--source", choices=SOURCES, default="ares", help="format of the saved export")
    parser.add_argument("--localhost", action="store_true", help="use Ollama on loopback instead of ARES Docker")
    args = parser.parse_args()
    try:
        prompt = args.question if args.question is not None else sys.stdin.read(2001)
        if args.source != "ares" and not args.export:
            parser.error("--source requires --export")
        summary = read_export(args.export, args.source) if args.export else None
        if summary is not None:
            print("Export counts", json.dumps(summary), flush=True)
        name, selected, draft = review(args.role, prompt,
                                       "127.0.0.1" if args.localhost else docker_address(), summary)
        print(name, "(model selection)" if selected else "(explicit role fallback)", file=sys.stderr)
        print(draft)
    except (OSError, http.client.HTTPException, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Review failed. {exc}\n")
