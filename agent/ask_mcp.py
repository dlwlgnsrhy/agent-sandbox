#!/usr/bin/env python3
"""Spec 018: two tools for any harness that speaks MCP: see which agents can be asked, and ask one.

Standard input/output, one JSON-RPC message per line. It holds no key and no rights: the gateway decides
by the network the request comes from.
"""
import http.client
import json
import os
import sys
import uuid

HOST = os.environ.get("AGENTS_HOST", "egress:8080")
# Both harnesses put this in front of the model from the first request (spec 016). Without it a real model kept searching its
# own container for books it had been told were not there, and never looked at the two tools.
HINT = "Each agent here holds only its own files. When the answer is not in yours, call find_agents to see who may have it, then ask_agent."
TOOLS = [
    {"name": "find_agents", "description": "List the other agents you may ask for help right now, and what each one is for.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "ask_agent", "description": "Hand a piece of work to another agent and get its answer. It cannot see your files or this conversation: say everything it needs.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "description": "a name from find_agents"},
                                                      "work": {"type": "string", "description": "what it should do and what to answer with"}},
                     "required": ["name", "work"]}},
]


def call(method, path, doc=None):
    c = http.client.HTTPConnection(HOST, timeout=660)
    c.request(method, path, body=json.dumps(doc) if doc else None, headers={"Content-Type": "application/json", "A2A-Version": "1.0"})
    r = c.getresponse()
    return r.status, json.loads(r.read())


def use(name, a):
    """Returns (text, is it an error)."""
    if name == "find_agents":
        _, doc = call("GET", "/agents")
        return "\n".join(f"{c['name']}: {c['description']}" for c in doc["agents"]) or "no agent can be asked", False
    if name != "ask_agent":
        return "no such tool", True
    to = str(a.get("name", ""))
    if not to.replace("-", "").replace("_", "").isalnum():
        return "no such agent", True
    _, doc = call("POST", f"/agents/{to}", {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {
        "message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"text": str(a.get("work", ""))}]}}})
    if "result" not in doc:
        return (doc.get("error") or {}).get("message", "failed") if isinstance(doc.get("error"), dict) else str(doc.get("error")), True
    return "\n".join(p["text"] for p in doc["result"]["message"]["parts"]), False


def answer(m):
    if m["method"] == "initialize":
        return {"protocolVersion": m["params"].get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "agents", "version": "1"}, "instructions": HINT}
    if m["method"] == "tools/list":
        return {"tools": TOOLS}
    if m["method"] == "tools/call":
        try:
            text, bad = use(m["params"]["name"], m["params"].get("arguments") or {})
        except (OSError, ValueError, http.client.HTTPException) as e:
            text, bad = f"failed: {type(e).__name__}", True
        return {"content": [{"type": "text", "text": text}], "isError": bad}
    return {}


def main():
    for x in sys.stdin:
        m = json.loads(x)
        if "id" in m and "method" in m:
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": answer(m)}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
