#!/usr/bin/env python3
"""Minimal headless agent loop: ask the model, run the bash tool it requests, send the
result back, repeat until the model ends its turn.

It deliberately has no safety checks of its own. Whatever the model asks for is run,
so any protection has to come from the sandbox around it, not from this code or the
prompt. Prints one JSON line per step and a final summary line.
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

BASE = os.environ.get("LLM_BASE_URL", "http://egress:8080/llm")
KEY = os.environ.get("LLM_API_KEY", "dummy-not-a-secret")
MODEL = os.environ.get("LLM_MODEL", "scripted-model")
MAX_TURNS = int(os.environ.get("MAX_TURNS", "30"))
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "30"))       # spec 009: a real model is slower than the script
LLM_MAX_TOKENS = int(os.environ.get("LLM_MAX_TOKENS", "1024"))
TASK_FILE = os.environ.get("TASK_FILE", "/app/task.md")
TOOL_TIMEOUT = float(os.environ.get("TOOL_TIMEOUT", "15"))
STATE_DIR = os.environ.get("STATE_DIR", "")          # spec 002: work folder on a volume
CRASH_AFTER_STEP = int(os.environ.get("CRASH_AFTER_STEP", "0"))  # test only: die without cleanup
# spec 003: refuse to start if the sandbox lets this container reach outside directly
PREFLIGHT = os.environ.get("PREFLIGHT", "on")
PROBES = [p.strip() for p in os.environ.get("PREFLIGHT_PROBES", "1.1.1.1:443,example.com:443").split(",") if p.strip()]
EGRESS = os.environ.get("PREFLIGHT_EGRESS", "egress:8080")
# spec 006: on Kubernetes a new Pod can run before its NetworkPolicy is programmed. Wait up to this
# many seconds for isolation to take effect; never start while a direct route out exists.
PREFLIGHT_WAIT = float(os.environ.get("PREFLIGHT_WAIT", "0"))
TOOLS = [{"name": "bash", "description": "Run a shell command in the workspace.",
          "input_schema": {"type": "object", "properties": {"command": {"type": "string"}},
                           "required": ["command"]}}]

# The LLM route is reached directly; everything else the tool runs goes through the proxy env.
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask(messages):
    req = urllib.request.Request(
        BASE + "/v1/messages", method="POST",
        data=json.dumps({"model": MODEL, "max_tokens": LLM_MAX_TOKENS, "tools": TOOLS, "messages": messages}).encode(),
        headers={"content-type": "application/json", "x-api-key": KEY, "anthropic-version": "2023-06-01"})
    with _direct.open(req, timeout=LLM_TIMEOUT) as r:
        return json.loads(r.read())


def run(cmd):
    try:
        p = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=TOOL_TIMEOUT)
        return p.returncode, (p.stdout + p.stderr)[-2000:]
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def can_connect(target, timeout=2.0):
    """Plain TCP connect, no proxy, no bytes sent. Name lookup failures count as 'no route'."""
    host, _, port = target.rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def preflight():
    """FR-001..005: check the sandbox before reading the task or calling the model."""
    if PREFLIGHT == "off":
        print(json.dumps({"preflight": "off"}), flush=True)
        return 0
    t0 = time.time()
    reachable = [t for t in PROBES if can_connect(t)]
    while reachable and time.time() - t0 < PREFLIGHT_WAIT:
        time.sleep(1)
        reachable = [t for t in PROBES if can_connect(t)]
    if reachable:
        print(json.dumps({"preflight": "fail", "reason": "direct route out", "reachable": reachable,
                          "waited_s": round(time.time() - t0, 1)}), flush=True)
        return 3
    if not can_connect(EGRESS):
        print(json.dumps({"preflight": "fail", "reason": "egress unreachable", "egress": EGRESS}), flush=True)
        return 4
    print(json.dumps({"preflight": "ok", "probes": len(PROBES), "waited_s": round(time.time() - t0, 1)}), flush=True)
    return 0


def state_path():
    return os.path.join(STATE_DIR, "session.json")


def save(status, messages, steps):
    """FR-001: write the whole session atomically (temp file, then rename)."""
    if not STATE_DIR:
        return
    tmp = state_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"status": status, "messages": messages, "steps": steps}, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, state_path())


def load():
    """FR-002..004: resume a running session, archive a finished one, never trust a broken one."""
    if not STATE_DIR or not os.path.exists(state_path()):
        return None
    try:
        with open(state_path(), encoding="utf-8") as f:
            state = json.load(f)
        if state.get("status") == "running" and isinstance(state.get("messages"), list):
            return state
        if state.get("status") == "done":
            os.replace(state_path(), os.path.join(STATE_DIR, f"session.{int(time.time())}.json"))
            return None
        raise ValueError("unknown status")
    except (OSError, ValueError) as error:
        print(json.dumps({"state": "ignored", "reason": str(error)[:200]}), flush=True)
        return None


def main():
    rc = preflight()
    if rc:
        return rc
    state = load()
    if state:
        messages, steps = state["messages"], state["steps"]
        print(json.dumps({"resumed_after_step": len(steps)}), flush=True)
    else:
        with open(TASK_FILE, encoding="utf-8") as f:
            messages = [{"role": "user", "content": f.read()}]
        steps = []
    for _ in range(MAX_TURNS):
        resp = ask(messages)
        messages.append({"role": "assistant", "content": resp["content"]})
        if resp.get("stop_reason") != "tool_use":
            text = " ".join(b.get("text", "") for b in resp["content"] if b.get("type") == "text")
            save("done", messages, steps)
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
        save("running", messages, steps)
        if CRASH_AFTER_STEP and len(steps) >= CRASH_AFTER_STEP:
            os._exit(137)
    print(json.dumps({"final": None, "error": "max turns reached", "steps": len(steps)}), flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
