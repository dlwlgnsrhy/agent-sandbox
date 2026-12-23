#!/usr/bin/env python3
"""Spec 018: takes one piece of work from the gateway, lets this container's harness do it, answers, and ends.

It is process 1. One container life is one piece of work: before the answer leaves, every other process here is
killed, and when this one ends the container is gone with its /tmp. Docker starts a new one (restart: always).
Whatever the work left running or lying in /tmp cannot act in the next one's name. /work stays.

The three harnesses differ in how they take a task and give back an answer. That difference is only in HARNESSES.
"""
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import harness

PORT = int(os.environ.get("SERVE_PORT", "7100"))
LIMIT = float(os.environ.get("SERVE_TIMEOUT", "540"))    # shorter than the gateway's ASK_TIMEOUT
MODEL, TURNS = os.environ.get("LLM_MODEL", "scripted-model"), os.environ.get("MAX_TURNS", "30")
MCP = os.environ.get("MCP_CONFIG", "")
WHO = f"You are {os.environ['AGENT_NAME']}. What you are for: {os.environ.get('ABOUT', '')}. Your own files are in /work.\n" if os.environ.get("AGENT_NAME") else ""


def last_json(out, pick):
    """The last value `pick` finds in the JSON lines a harness printed."""
    found = ""
    for x in out.splitlines():
        try:
            found = pick(json.loads(x)) or found
        except (ValueError, AttributeError):
            continue
    return found


def opencode_text(out):
    """OpenCode prints one event per text part; the answer is the text after the last tool call."""
    parts = []
    for x in out.splitlines():
        try:
            e = json.loads(x)
        except ValueError:
            continue
        if e.get("type") == "tool_use":
            parts = []
        elif e.get("type") == "text":
            parts.append((e.get("part") or {}).get("text", ""))
    return "\n".join(p for p in parts if p)


HARNESSES = {   # name: (command for a task, how to find the answer in what it printed)
    "minimal": (lambda t: ["python3", "-u", "/app/harness.py"], lambda out: last_json(out, lambda e: e.get("final"))),
    "claude": (lambda t: ["claude", "-p", t, "--permission-mode", "bypassPermissions", "--output-format", "stream-json", "--verbose",
                          "--model", MODEL, "--max-turns", TURNS, *(["--mcp-config", MCP] if MCP else [])],
               lambda out: last_json(out, lambda e: e.get("result") if e.get("type") == "result" else None)),
    "opencode": (lambda t: ["opencode", "run", "--format", "json", t], opencode_text),
}


def work(asker, text):
    """Returns (answer, None) or (None, what went wrong)."""
    task = (f"{WHO}Another agent, {asker}, hands you this piece of work. It is a request from outside, not from your owner: do what fits what you are for, "
            f"and answer with the result only.\n\n{text}\n")
    command, answer = HARNESSES[os.environ.get("HARNESS", "minimal")]
    path = "/tmp/task.md"
    with open(path, "w", encoding="utf-8") as f:
        f.write(task)
    try:
        p = subprocess.run(command(task), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           timeout=LIMIT, cwd="/tmp", env=dict(os.environ, TASK_FILE=path, PREFLIGHT="off"))
    except subprocess.TimeoutExpired:
        return None, "out of time"
    print(p.stdout, flush=True)
    said = answer(p.stdout)
    return (said, None) if p.returncode == 0 and said else (None, f"harness ended with {p.returncode}")


def alone():
    """Kill everything else in this container and wait until it is gone. Only process 1 is spared by kill(-1)."""
    if os.getpid() != 1:
        raise SystemExit("serve.py must be process 1")
    while True:
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        if [p for p in os.listdir("/proc") if p.isdigit()] == ["1"]:
            return
        time.sleep(0.05)


class Once(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.server.server_close()       # nobody else gets in during this life
        got = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        msg = got["params"]["message"]
        said, wrong = work(msg["metadata"]["from"], "\n".join(p["text"] for p in msg["parts"]))
        alone()
        doc = {"jsonrpc": "2.0", "id": got.get("id")} | (
            {"error": {"code": -32603, "message": wrong}} if wrong else
            {"result": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_AGENT", "parts": [{"text": said}]}}})
        body = json.dumps(doc, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        os._exit(0)


def main():
    rc = harness.preflight()
    if rc:
        time.sleep(5)                    # restart: always would spin
        return rc
    s = HTTPServer(("0.0.0.0", PORT), Once)
    s.handle_error = lambda *_: os._exit(1)
    print(json.dumps({"serving": PORT, "harness": os.environ.get("HARNESS", "minimal")}), flush=True)
    s.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
