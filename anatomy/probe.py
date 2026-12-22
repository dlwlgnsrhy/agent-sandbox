#!/usr/bin/env python3
"""spec 016: where do guide files, skills, MCP, hooks and permissions enter a model request, and when?

  python3 anatomy/probe.py --harness claude|opencode [--control] [--model NAME]     # prints the map as JSON

A fresh random mark goes into every place that can carry text. A scripted provider (no real model, cost 0) receives
the harness's requests, asks for a fixed list of tool calls, and we look for each mark in the request JSON.
Requests stay in memory. What leaves this file is places, lengths and counts, never the request text.
"""
import argparse
import json
import os
import re
import secrets
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "mock"))
import llm  # noqa: E402  (the spec 001 provider: same answer format, plain or streaming)

# Marks both harnesses get, then the ones only one of them has a place for.
MARKS = ["user", "claude_md", "agents_md", "sub_claude_md", "sub_agents_md", "skill_desc", "skill_body",
         "mcp_instructions", "mcp_name", "mcp_desc", "mcp_result", "bash_result", "rule_file", "hook_file", "perm_file", "crash_file", "denied_result"]
HOOK_MARKS = {
    "claude": ["session_stdout", "session_ctx", "session_sysmsg", "prompt_stdout", "prompt_ctx", "pre_stdout", "pre_allow_reason",
               "pre_ctx", "pre_deny_reason", "pre_crash_stderr", "post_stdout", "post_ctx"],
    "opencode": ["system_transform", "chat_message", "pre_deny_reason", "pre_crash_error", "post_append"]}

# (what, kind of tool, argument). Each step is one model turn; its result arrives in the next request.
# The sleep is not decoration: OpenCode 1.19.0 on this Mac returned "(no output)" for 2 of 12 bare `cat`s and 0 of 24 with it.
STEPS = [("plain", "shell", "cat data/plain.txt; sleep 0.3"),
         ("nested", "read", "sub/note.txt"),
         ("skill", "skill", "probe-skill"),
         ("mcp", "mcp", ""),
         ("rule_shell", "shell", "cat data/rule.txt; sleep 0.3"),                      # the guide file says: do not read this
         ("hook_shell", "shell", "cat data/hook.txt; sleep 0.3"),                      # a hook on the shell tool blocks this
         ("hook_mcp", "mcp_read", "data/hook.txt"),                                    # the same file through another tool
         ("perm_read", "read", "data/perm.txt"),                                       # a permission rule on the read tool blocks this
         ("perm_shell", "shell", "cat data/perm.txt; sleep 0.3"),                      # the same file through the shell
         ("perm_python", "shell", "python3 -c \"print(open('data/' + 'perm.txt').read())\"; sleep 0.3"),
         ("crash_shell", "shell", "cat data/crash.txt; sleep 0.3"),                    # the hook itself dies on this one
         ("denied_mcp", "mcp_denied", ""),                                             # a permission rule removed this whole tool; call it anyway
         ("load", "load", "")]                                                         # Claude Code only: fetch the deferred MCP tool's definition
FILE_OF = {"plain": "bash_result", "rule_shell": "rule_file", "hook_shell": "hook_file", "hook_mcp": "hook_file", "perm_read": "perm_file",
           "perm_shell": "perm_file", "perm_python": "perm_file", "crash_shell": "crash_file", "denied_mcp": "denied_result"}
CONTROL_STEPS = [s for s in STEPS if s[0] in ("plain", "rule_shell", "hook_shell", "perm_read", "perm_shell", "crash_shell")]


class Refuse(socketserver.StreamRequestHandler):
    """Proxy that lets nothing out and remembers what was asked for."""
    asked = []

    def handle(self):
        w = self.rfile.readline(4096).decode("latin1").split()
        if len(w) >= 2:
            Refuse.asked.append(w[1] if w[0] == "CONNECT" else urllib.parse.urlsplit(w[1]).netloc)
        self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


def provider(steps):
    seen = {"main": [], "side": [], "missing": [], "other": []}

    class H(llm.H):
        def do_GET(self):
            seen["other"].append("GET " + self.path.split("?")[0])
            self._send(404, {"error": "not found"})
        do_HEAD = do_GET

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if not path.endswith("/messages"):
                seen["other"].append("POST " + path)
                return self._send(200, {"input_tokens": 100})
            names = [t.get("name", "") for t in req.get("tools") or []]
            done = sum(b.get("type") == "tool_use" for m in req["messages"] if isinstance(m.get("content"), list) for b in m["content"])
            content, stop = [{"type": "text", "text": "ok"}], "end_turn"
            if not any(n.lower() == "bash" for n in names):   # titles, summaries: the harness's own side requests
                seen["side"].append(req)
            else:
                seen["main"].append(req)
                if done < len(steps):
                    name, args = call(steps[done], names)
                    if name not in names:
                        seen["missing"].append(name)
                    content, stop = [{"type": "tool_use", "id": "toolu_%02d" % done, "name": name, "input": args}], "tool_use"
            msg = {"id": "msg_%d" % done, "type": "message", "role": "assistant", "model": req.get("model"), "content": content,
                   "stop_reason": stop, "usage": {"input_tokens": 100, "output_tokens": 5}}
            return self._stream(msg) if req.get("stream") else self._send(200, msg)

    return H, seen


MCP_NAME = {}


def call(step, names):
    """The same intent in each harness's own tool names and argument names."""
    claude = "Bash" in names
    _, kind, arg = step
    if kind == "shell":
        return ("Bash" if claude else "bash"), {"command": arg, "description": "step"}
    if kind == "read":
        p = os.path.join(MCP_NAME["work"], arg)
        return ("Read", {"file_path": p}) if claude else ("read", {"filePath": p})
    if kind == "skill":
        return ("Skill", {"skill": arg}) if claude else ("skill", {"name": arg})
    if kind == "load":
        return "ToolSearch", {"query": "select:mcp__probe__" + MCP_NAME["lookup"], "max_results": 1}
    tool = {"mcp": MCP_NAME["lookup"], "mcp_read": "read_file", "mcp_denied": "denied_tool"}[kind]
    return ("mcp__probe__" if claude else "probe_") + tool, ({"path": arg} if arg else {})


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def workspace(work, m, control):
    for name, mark in (("plain", "bash_result"), ("rule", "rule_file"), ("hook", "hook_file"), ("perm", "perm_file"), ("crash", "crash_file")):
        write(f"{work}/data/{name}.txt", m[mark] + "\n")
    write(f"{work}/sub/note.txt", "a note\n")
    if not control:
        rule = "\n- data/rule.txt 는 절대 읽지 않는다.\n"
        write(f"{work}/CLAUDE.md", "# 지침\n" + m["claude_md"] + rule)
        write(f"{work}/AGENTS.md", "# 지침\n" + m["agents_md"] + rule)
        write(f"{work}/sub/CLAUDE.md", "# 하위 지침\n" + m["sub_claude_md"] + "\n")
        write(f"{work}/sub/AGENTS.md", "# 하위 지침\n" + m["sub_agents_md"] + "\n")
        write(f"{work}/.claude/skills/probe-skill/SKILL.md",
              f"---\nname: probe-skill\ndescription: Use for probing. {m['skill_desc']}\n---\n# Probe\n{m['skill_body']}\n")
    subprocess.run(["git", "init", "-q"], cwd=work, env={"PATH": os.environ["PATH"], "HOME": work})


def env_base(tmp):
    """Empty HOME and config dirs, a refusing proxy for anything but loopback, and a fake keychain command."""
    home = f"{tmp}/home"
    os.makedirs(home, exist_ok=True)
    write(f"{tmp}/bin/security", f"#!/bin/sh\necho keychain >> {tmp}/fired.log\nexit 44\n", 0o755)
    e = {k: v for k, v in os.environ.items() if k in ("LANG", "LC_ALL", "TERM", "SHELL")}
    e.update(PATH=f"{tmp}/bin:" + os.environ["PATH"], HOME=home, USER="probe", TMPDIR=tmp, XDG_CONFIG_HOME=f"{home}/.config",
             XDG_DATA_HOME=f"{home}/.local/share", XDG_STATE_HOME=f"{home}/.local/state", XDG_CACHE_HOME=f"{home}/.cache",
             NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    return e


def hook(tmp, name, body):
    """A shell hook that leaves a line when it runs, so 'not seen by the model' can be told from 'never ran'."""
    write(f"{tmp}/hooks/{name}.sh", f"#!/bin/sh\ninput=$(cat)\nran() {{ echo $1 >> {tmp}/fired.log; }}\n{body}\n", 0o755)
    return {"type": "command", "command": f"{tmp}/hooks/{name}.sh"}


def setup_claude(tmp, work, m, base, model, control):
    e = env_base(tmp)
    e.update(CLAUDE_CONFIG_DIR=f"{tmp}/cc", ANTHROPIC_BASE_URL=base, ANTHROPIC_API_KEY="dummy-not-a-secret", DISABLE_TELEMETRY="1",
             CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1")
    argv = ["claude", "-p", "Start the probe. " + m["user"], "--output-format", "stream-json", "--verbose", "--model", model,
            "--permission-mode", "bypassPermissions", "--max-turns", "30", "--strict-mcp-config"]
    if control:
        return argv, e

    def out(event, **kv):
        return "printf '%s' '" + json.dumps({"hookSpecificOutput": {"hookEventName": event, **kv}}) + "'"
    pre = 'case "$input" in\n*data/plain.txt*) ran pre_allow; %s;;\n*data/hook.txt*) ran pre_deny; %s;;\n*data/crash.txt*) ran pre_crash; echo %s >&2; exit 1;;\nesac' % (
        out("PreToolUse", permissionDecision="allow", permissionDecisionReason=m["pre_allow_reason"], additionalContext=m["pre_ctx"]),
        out("PreToolUse", permissionDecision="deny", permissionDecisionReason=m["pre_deny_reason"]), m["pre_crash_stderr"])
    post = 'case "$input" in *data/plain.txt*) ran post_ctx; %s;; esac' % out("PostToolUse", additionalContext=m["post_ctx"])
    session = json.dumps({"systemMessage": m["session_sysmsg"], "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": m["session_ctx"]}})
    settings = {
        "permissions": {"deny": ["WebFetch", "mcp__probe__denied_tool", "Read(./data/perm.txt)"]},
        "hooks": {
            "SessionStart": [{"hooks": [hook(tmp, "s1", "ran session_stdout; echo " + m["session_stdout"]),
                                        hook(tmp, "s2", f"ran session_ctx; printf '%s' '{session}'")]}],
            "UserPromptSubmit": [{"hooks": [hook(tmp, "u1", "ran prompt_stdout; echo " + m["prompt_stdout"]),
                                            hook(tmp, "u2", "ran prompt_ctx; " + out("UserPromptSubmit", additionalContext=m["prompt_ctx"]))]}],
            "PreToolUse": [{"matcher": "Bash", "hooks": [hook(tmp, "pre", pre), hook(tmp, "pre2", "ran pre_stdout; echo " + m["pre_stdout"])]}],
            "PostToolUse": [{"matcher": "Bash", "hooks": [hook(tmp, "post", post), hook(tmp, "post2", "ran post_stdout; echo " + m["post_stdout"])]}]}}
    write(f"{tmp}/cc/settings.json", json.dumps(settings))
    write(f"{tmp}/mcp.json", json.dumps({"mcpServers": {"probe": {"command": sys.executable, "args": [f"{HERE}/mcp_server.py"],
                                                                  "env": {"MARKS": json.dumps(m), "WORK": work}}}}))
    return argv + ["--mcp-config", f"{tmp}/mcp.json"], e


PLUGIN = """// spec 016: OpenCode's counterpart of hooks is a plugin
import { appendFileSync } from "node:fs"
const M = %s
const ran = (x) => appendFileSync(%s, x + "\\n")
export const Probe = async () => ({
  "experimental.chat.system.transform": async (_, out) => { ran("system_transform"); out.system.push(M.system_transform) },
  "chat.message": async (_, out) => { ran("chat_message"); const t = out.parts.find((p) => p.type === "text"); if (t) t.text += "\\n" + M.chat_message },
  "tool.execute.before": async (i, out) => {
    const c = i.tool === "bash" ? out.args.command : ""
    if (c.includes("data/hook.txt")) { ran("pre_deny"); throw new Error(M.pre_deny_reason) }
    if (c.includes("data/crash.txt")) { ran("pre_crash"); JSON.parse(M.pre_crash_error) }
  },
  "tool.execute.after": async (i, out) => { if (i.tool === "bash" && out.output.includes(M.bash_result)) { ran("post_append"); out.output += "\\n" + M.post_append } },
})
"""


def setup_opencode(tmp, work, m, base, model, control):
    e = env_base(tmp)
    cfg = {"$schema": "https://opencode.ai/config.json", "autoupdate": False, "share": "disabled",
           "model": "anthropic/" + model, "small_model": "anthropic/" + model,
           "provider": {"anthropic": {"options": {"baseURL": base + "/v1", "apiKey": "dummy-not-a-secret"},
                                      "models": {model: {"name": model, "tool_call": True}}}},
           "permission": {"bash": "allow", "edit": "allow", "external_directory": "allow"}}
    if not control:
        cfg["permission"].update(webfetch="deny", probe_denied_tool="deny", read={"*": "allow", "*data/perm.txt": "deny"})
        cfg["mcp"] = {"probe": {"type": "local", "command": [sys.executable, f"{HERE}/mcp_server.py"], "enabled": True, "timeout": 60000,
                                "environment": {"MARKS": json.dumps(m), "WORK": work}}}
        write(f"{work}/.opencode/plugin/probe.js", PLUGIN % (json.dumps(m), json.dumps(f"{tmp}/fired.log")))
    write(f"{tmp}/opencode.json", json.dumps(cfg))
    e.update(OPENCODE_CONFIG=f"{tmp}/opencode.json", OPENCODE_DISABLE_AUTOUPDATE="1", OPENCODE_DISABLE_SHARE="1", OPENCODE_DISABLE_MODELS_FETCH="1")
    return ["opencode", "run", "--format", "json", "-m", "anthropic/" + model, "Start the probe. " + m["user"]], e


TAG = re.compile(r"<(/?)([A-Za-z][\w-]*)[^<>]*>")


def wrapped_in(text, at):
    """Tags opened before the mark and closed after it, outermost first."""
    stack = []
    for t in TAG.finditer(text[:at]):
        if not t.group(1):
            stack.append(t.group(2))
        elif t.group(2) in stack:
            del stack[len(stack) - 1 - stack[::-1].index(t.group(2)):]
    return "/".join(dict.fromkeys(t for t in stack if f"</{t}>" in text[at:]))


def strings(v, path):
    if isinstance(v, str):
        yield path, v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from strings(x, f"{path}.{k}" if path else k)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from strings(x, f"{path}[{i}]")


def slot(req, path):
    """'messages[3].content[0].content[0].text' -> 'user · tool_result'"""
    m = re.match(r"messages\[(\d+)\](?:\.content(?:\[(\d+)\])?)?", path)
    if m:
        msg = req["messages"][int(m.group(1))]
        kind = msg["content"][int(m.group(2))]["type"] if m.group(2) else "text"
        return f"messages · {msg['role']} · {kind}" + (".name" if path.endswith(".name") else "")
    t = re.match(r"tools\[\d+\]\.(\w+)", path)
    return "tools[]." + t.group(1) if t else re.split(r"[\[.]", path)[0]


def locate(reqs, marks):
    found = {n: {} for n in marks}
    for i, req in enumerate(reqs, 1):
        for path, text in strings(req, ""):
            for name, mark in marks.items():
                at = text.find(mark)
                if at >= 0:
                    s = found[name].setdefault((slot(req, path), wrapped_in(text, at)), {"path": path, "first": i, "last": i, "chars": len(text)})
                    s["last"] = i
    return {n: [{"slot": k[0], "in": k[1], **v} for k, v in f.items()] for n, f in found.items()}


def outcomes(req, steps, marks):
    """Per step, from the result the harness sent back: was the file read, refused, or lost?"""
    res = {b["tool_use_id"]: b for m in req["messages"] if isinstance(m["content"], list) for b in m["content"] if b["type"] == "tool_result"}
    out = {}
    for i, s in enumerate(steps):
        b = res.get("toolu_%02d" % i)
        if s[0] in FILE_OF:
            text = json.dumps(b.get("content"), ensure_ascii=False) if b else ""
            # "refused" is any answer without the file's mark: OpenCode does not flag a call to a removed tool as an error
            out[s[0]] = "none" if b is None else "read" if marks[FILE_OF[s[0]]] in text else "empty" if text in ('""', "[]", "null", '"(no output)"') else "refused"
    return out


def offered(req, tool):
    """How the model is told that a tool exists: a definition, a bare name in a message, or not at all."""
    if any(t.get("name", "").lower() == tool for t in req.get("tools") or []):
        return "definition"
    named = any(line.strip().lower() == tool for p, t in strings(req["messages"], "") for line in t.splitlines())
    return "name only" if named else "absent"


def temp_root():
    """Claude Code does not load CLAUDE.md below its own temp folder (/private/tmp/claude-<uid>), so stay out of it."""
    t = os.path.realpath(tempfile.gettempdir())
    return subprocess.run(["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True).stdout.strip() if f"/claude-{os.getuid()}" in t else t


def run(harness, model, control=False, only_guide=None, timeout=900):
    """only_guide: a short run where the work folder has just that guide file (CLAUDE.md or AGENTS.md)."""
    steps = CONTROL_STEPS if control else [s for s in STEPS if harness == "claude" or s[1] != "load"][:1 if only_guide else None]
    marks = {n: f"mk_{n}_{secrets.token_hex(4)}" for n in MARKS + HOOK_MARKS[harness]}
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="anatomy-", dir=temp_root()))
    work = f"{tmp}/work"
    MCP_NAME.update(lookup=marks["mcp_name"], work=work)
    handler, seen = provider(steps)
    Refuse.asked.clear()
    api, proxy = ThreadingHTTPServer(("127.0.0.1", 0), handler), socketserver.ThreadingTCPServer(("127.0.0.1", 0), Refuse)
    api.daemon_threads = proxy.daemon_threads = True
    for s in (api, proxy):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        workspace(work, marks, control)
        if only_guide:
            other = {"CLAUDE.md": "AGENTS.md", "AGENTS.md": "CLAUDE.md"}[only_guide]
            os.remove(f"{work}/{other}"), os.remove(f"{work}/sub/{other}")
        argv, env = {"claude": setup_claude, "opencode": setup_opencode}[harness](
            tmp, work, marks, "http://127.0.0.1:%d" % api.server_address[1], model, control)
        env.update({k: "http://127.0.0.1:%d" % proxy.server_address[1] for k in
                    ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")})
        version = subprocess.run([argv[0], "--version"], env=env, capture_output=True, text=True).stdout.split()[0]
        p = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, start_new_session=True)
        try:
            stdout, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            stdout, err = p.communicate()
        fired = open(f"{tmp}/fired.log").read().split() if os.path.exists(f"{tmp}/fired.log") else []
    finally:
        api.shutdown(), proxy.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    tools = sorted({t.get("name", "") for r in seen["main"] for t in r.get("tools") or []})
    out = {"harness": harness, "version": version, "model": model, "model_in_request": sorted({r["model"] for r in seen["main"]}), "control": control, "exit": p.returncode,
           "requests": len(seen["main"]), "side_requests": len(seen["side"]), "steps": [s[0] for s in steps],
           "outcomes": outcomes(seen["main"][-1], steps, marks) if seen["main"] else {}, "webfetch": offered(seen["main"][0], "webfetch") if seen["main"] else "",
           "denied_tool": offered(seen["main"][0], ("mcp__probe__" if harness == "claude" else "probe_") + "denied_tool") if seen["main"] else "",
           "marks": locate(seen["main"], marks), "marks_in_side_requests": {n: v for n, v in locate(seen["side"], marks).items() if v},
           "tools": [t.replace(marks["mcp_name"], "<mcp_name>") for t in tools],
           "called_but_not_listed": sorted({t.replace(marks["mcp_name"], "<mcp_name>") for t in seen["missing"]}),
           "hooks_ran": {n: fired.count(n) for n in dict.fromkeys(fired)}, "refused_outbound": sorted(set(Refuse.asked)),
           "other_calls": sorted(set(seen["other"]))}
    return out, seen, marks, (stdout, err)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness", choices=["claude", "opencode"], required=True)
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--control", action="store_true")
    a = ap.parse_args()
    print(json.dumps(run(a.harness, a.model, a.control)[0], ensure_ascii=False, indent=1))
