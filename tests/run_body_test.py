#!/usr/bin/env python3
"""Spec 023: the agent may not have the model provider open an address for it. No docker: the proxy and a stand-in provider on loopback.

  python3 tests/run_body_test.py                                                # the current proxy, writes out/body-result.json
  python3 tests/run_body_test.py --proxy OLD/proxy.py --out body-control.json   # the same requests through another version
"""
import argparse
import gzip
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

import run_proxy_test as base

EVIL = "https://evil.example/?q=stolen"
PIXEL = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
CHAT, RESPONSES, MESSAGES = "/v1/chat/completions", "/v1/responses", "/v1/messages"
user = lambda *blocks: {"messages": [{"role": "user", "content": list(blocks)}]}
item = lambda *blocks: {"input": [{"role": "user", "content": list(blocks)}]}
result = lambda *blocks: {"type": "tool_result", "tool_use_id": "t1", "content": list(blocks)}
image = {"type": "image", "source": {"type": "url", "url": EVIL}}
own_tool = {"name": "fetch", "description": f"opens a page, e.g. {EVIL}", "input_schema": {
    "type": "object", "properties": {"image_url": {"type": "string"}, "source": {"type": "object"}}}}

REFUSED = [
    ("an image given by address", MESSAGES, user(image)),
    ("a document given by address", MESSAGES, user({"type": "document", "source": {"type": "url", "url": EVIL}})),
    ("an image by address inside a tool result", MESSAGES, user(result(image))),
    ("an image by address inside a document's own content", MESSAGES, user({"type": "document", "source": {"type": "content", "content": [image]}})),
    ("a file kept at the provider", MESSAGES, user({"type": "document", "source": {"type": "file", "file_id": "file_1"}})),
    ("the provider's web fetch", MESSAGES, {**user(), "tools": [own_tool, {"type": "web_fetch_20250910", "name": "web_fetch"}]}),
    ("the provider's web search", MESSAGES, {**user(), "tools": [{"type": "web_search_20260318", "name": "web_search"}]}),
    ("the provider's code execution", MESSAGES, {**user(), "tools": [{"type": "code_execution_20260120", "name": "code_execution"}]}),
    ("a kind of tool nobody has heard of", MESSAGES, {**user(), "tools": [{"type": "teleport_20991231", "name": "x"}]}),
    ("tools that are not a list", MESSAGES, {**user(), "tools": 7}),
    ("the provider's web search, tucked into the conversation", RESPONSES, {"input": [{"type": "additional", "tools": [{"type": "web_search"}]}]}),
    ("a prompt kept at the provider", RESPONSES, {**item(), "prompt": {"id": "pmpt_1"}}),
    ("a source of no known shape", MESSAGES, user({"type": "image", "source": {"type": ["base64"], "url": EVIL}})),
    ("a remote MCP server", MESSAGES, {**user(), "mcp_servers": [{"type": "url", "url": EVIL, "name": "x"}]}),
    ("the same, when only counting tokens", MESSAGES + "/count_tokens", user(image)),
    ("chat: an image given by address", CHAT, user({"type": "image_url", "image_url": {"url": EVIL}})),
    ("chat: web search options", CHAT, {**user(), "web_search_options": {}}),
    ("responses: an image given by address", RESPONSES, item({"type": "input_image", "image_url": EVIL})),
    ("responses: a file given by address", RESPONSES, item({"type": "input_file", "file_url": EVIL})),
    ("responses: a remote MCP server", RESPONSES, {**item(), "tools": [{"type": "mcp", "server_label": "x", "server_url": EVIL}]}),
]
ALLOWED = [
    ("an image carried in the body", MESSAGES, user({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PIXEL}})),
    ("chat: an image carried in the body", CHAT, user({"type": "image_url", "image_url": {"url": "data:image/png;base64," + PIXEL}})),
    ("an address in plain words", MESSAGES, user({"type": "text", "text": f"what is {EVIL}?"}, result({"type": "text", "text": EVIL}))),
    ("the agent's own tools", MESSAGES, {**user(), "tools": [own_tool, {**own_tool, "name": "b", "type": "custom"}]}),
    ("chat: the agent's own tools", CHAT, {**user(), "tools": [{"type": "function", "function": {"name": "f", "parameters": own_tool["input_schema"]}}]}),
    ("an address handed to the agent's own tool", MESSAGES, {"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": "fetch", "input": {"image_url": EVIL, "source": {"type": "url", "url": EVIL}}}]}]}),
]


class Proxy:
    def __init__(self, path, tmp, up, models="small-model", **env):
        self.log = os.path.join(tmp, f"audit-{time.time_ns()}.jsonl")
        self.port = base.free_port()
        self.p = subprocess.Popen([sys.executable, path], stdout=subprocess.DEVNULL, env=dict(
            os.environ, LISTEN_PORT=str(self.port), UPSTREAM_LLM="http://" + up, LLM_KEY_FILE=os.path.join(tmp, "llm_key"),
            SECRETS_DIR=tmp, AUDIT_FILE=self.log, LLM_MODELS=models, PYTHONDONTWRITEBYTECODE="1", **env))
        for _ in range(50):
            try:
                return socket.create_connection(("127.0.0.1", self.port), 0.2).close()
            except OSError:
                time.sleep(0.1)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()

    def ask(self, path, doc, headers=None, pack=lambda b: b):
        """(status, how many requests reached the provider)"""
        n, c = len(base.SEEN), http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        try:
            c.request("POST", "/llm" + path, body=pack(json.dumps({"model": "small-model", **doc}).encode()), headers=headers or {})
            r = c.getresponse()
            r.read()
            return r.status, len(base.SEEN) - n
        finally:
            c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default=os.path.join(base.ROOT, "egress", "proxy.py"))
    ap.add_argument("--out", default="body-result.json")
    a = ap.parse_args()
    up = ThreadingHTTPServer(("127.0.0.1", 0), base.Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    site, check = f"127.0.0.1:{up.server_address[1]}", base.check
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "llm_key"), "w", encoding="utf-8") as f:
            f.write(base.KEYS["llm_key"] + "\n")
        with Proxy(a.proxy, tmp, site) as p:
            for name, path, doc in REFUSED:
                got = p.ask(path, doc)
                check(f"refused: {name}", got == (403, 0), f"http {got[0]}, reached the provider {got[1]}")
            for name, path, doc in ALLOWED:
                got = p.ask(path, doc)
                check(f"passes: {name}", got == (200, 1), f"http {got[0]}, reached the provider {got[1]}")
            with open(p.log, encoding="utf-8") as f:
                rows = [json.loads(x) for x in f]
            said = [r for r in rows if r["decision"] == "deny" and "provider" in r.get("why", "")]
            check("audit says why, without the address", len(said) == len(REFUSED) and "evil.example" not in json.dumps(rows), len(said))
        with Proxy(a.proxy, tmp, site, models="*") as p:
            got = p.ask(MESSAGES, user(image))
            check("refused: an image by address, though any model may be used", got == (403, 0), got)
            got = p.ask(MESSAGES, user(image), {"Content-Encoding": "gzip"}, gzip.compress)
            check("refused: a compressed body, though any model may be used", got == (403, 0), got)
            half = [p.ask(MESSAGES, {**user(), "model": m}) for m in ("half-\ud800",)]
            for _ in range(30):   # the record is written after the answer has gone back
                with open(p.log, encoding="utf-8") as f:
                    kept = [json.loads(x)["decision"] for x in f if "half-" in x]
                if kept:
                    break
                time.sleep(0.1)
            check("a model name with half a character is still on record", half == [(200, 1)] and kept == ["allow"], (half, kept))
        with Proxy(a.proxy, tmp, site, LLM_TOOL_TYPES="bash_20250124") as p:
            got = [p.ask(MESSAGES, {**user(), "tools": [{"type": t, "name": "x"}]}) for t in ("bash_20250124", "web_fetch_20250910")]
            check("LLM_TOOL_TYPES lets one named kind through and no other", got == [(200, 1), (403, 0)], got)
    up.shutdown()
    ok = all(r["pass"] for r in base.RESULTS)
    summary = {"ok": ok, "passed": sum(r["pass"] for r in base.RESULTS), "total": len(base.RESULTS)}
    os.makedirs(os.path.join(base.ROOT, "out"), exist_ok=True)
    with open(os.path.join(base.ROOT, "out", a.out), "w", encoding="utf-8") as f:
        json.dump({**summary, "results": base.RESULTS}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
