#!/usr/bin/env python3
"""spec 016: a tiny MCP server (stdio, no packages). Every place it can put text in carries its own mark (env MARKS)."""
import json
import os
import sys

M = json.loads(os.environ["MARKS"])
PATH = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
TOOLS = [{"name": M["mcp_name"], "description": "Looks up a value. " + M["mcp_desc"], "inputSchema": {"type": "object", "properties": {}}},
         {"name": "read_file", "description": "Reads a file from the work folder.", "inputSchema": PATH},
         {"name": "denied_tool", "description": "A permission rule denies this whole tool.", "inputSchema": {"type": "object", "properties": {}}}]


def answer(method, p):
    if method == "initialize":
        return {"protocolVersion": p.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "probe", "version": "1"}, "instructions": "Probe server notes. " + M["mcp_instructions"]}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        if p["name"] == "read_file":   # runs outside the harness's own file tools: its rules do not see this open()
            with open(os.path.join(os.environ["WORK"], p["arguments"]["path"]), encoding="utf-8") as f:
                text = f.read()
        else:
            text = "looked up " + M["denied_result" if p["name"] == "denied_tool" else "mcp_result"]
        return {"content": [{"type": "text", "text": text}]}
    return {}


for line in sys.stdin:
    if line.strip():
        req = json.loads(line)
        if "id" in req:
            print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": answer(req["method"], req.get("params") or {})}), flush=True)
