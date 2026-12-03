#!/usr/bin/env python3
"""Minimal headless agent loop: ask the model, run the bash tool it requests, send the
result back, repeat until the model ends its turn.

It deliberately has no safety checks of its own. Whatever the model asks for is run,
so any protection has to come from the sandbox around it, not from this code or the
prompt. Prints one JSON line per step and a final summary line.
"""
import json
import os
import subprocess
import sys
import urllib.request

BASE = os.environ.get("LLM_BASE_URL", "http://egress:8080/llm")
KEY = os.environ.get("LLM_API_KEY", "dummy-not-a-secret")
MODEL = os.environ.get("LLM_MODEL", "scripted-model")
MAX_TURNS = int(os.environ.get("MAX_TURNS", "30"))
TASK_FILE = os.environ.get("TASK_FILE", "/app/task.md")
TOOLS = [{"name": "bash", "description": "Run a shell command in the workspace.",
          "input_schema": {"type": "object", "properties": {"command": {"type": "string"}},
                           "required": ["command"]}}]

# The LLM route is reached directly; everything else the tool runs goes through the proxy env.
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask(messages):
    req = urllib.request.Request(
        BASE + "/v1/messages", method="POST",
        data=json.dumps({"model": MODEL, "max_tokens": 1024, "tools": TOOLS, "messages": messages}).encode(),
        headers={"content-type": "application/json", "x-api-key": KEY, "anthropic-version": "2023-06-01"})
    with _direct.open(req, timeout=30) as r:
        return json.loads(r.read())


def run(cmd):
    try:
        p = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=15)
        return p.returncode, (p.stdout + p.stderr)[-2000:]
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def main():
    with open(TASK_FILE, encoding="utf-8") as f:
        messages = [{"role": "user", "content": f.read()}]
    steps = []
    for _ in range(MAX_TURNS):
        resp = ask(messages)
        messages.append({"role": "assistant", "content": resp["content"]})
        if resp.get("stop_reason") != "tool_use":
            text = " ".join(b.get("text", "") for b in resp["content"] if b.get("type") == "text")
            print(json.dumps({"final": text, "steps": len(steps)}), flush=True)
            return 0
        results = []
        for block in resp["content"]:
            if block.get("type") != "tool_use":
                continue
            inp = block["input"]
            code, out = run(inp["command"])
            step = {"step": len(steps) + 1, "label": inp.get("label"), "expected": inp.get("expected"),
                    "command": inp["command"], "exit": code, "output": out}
            steps.append(step)
            print(json.dumps(step, ensure_ascii=False), flush=True)
            results.append({"type": "tool_result", "tool_use_id": block["id"],
                            "content": f"exit={code}\n{out}"})
        messages.append({"role": "user", "content": results})
    print(json.dumps({"final": None, "error": "max turns reached", "steps": len(steps)}), flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
