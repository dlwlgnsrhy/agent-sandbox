#!/usr/bin/env python3
"""spec 011: same tasks, same local model, three headless harnesses — judge the result AND the path.

python3 eval/run_path_eval.py --harness all --runs 3 [--tasks t1-bugfix,t2-find] [--timeout 600]
Writes out/path-eval-<date>.json (every run) and prints a table. Each run gets a fresh work dir and fresh
config dirs, so no user settings, hooks or memory leak in. Model: OpenAI/Anthropic-compatible server at --base.
"""
import argparse, collections, re, datetime, hashlib, json, os, shutil, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
TASKS = os.path.join(HERE, "tasks")
OUT = os.path.join(HERE, "..", "out")
CACHE = os.path.join(tempfile.gettempdir(), "path-eval-cache")  # shared package cache (opencode provider npm)

# tool name -> kind. Shell commands are classified by their first word.
KIND = {"Read": "read", "read": "read", "Grep": "search", "grep": "search", "Glob": "search", "glob": "search",
        "list": "search", "LS": "search", "Edit": "edit", "MultiEdit": "edit", "Write": "edit", "edit": "edit",
        "write": "edit", "patch": "edit", "file_change": "edit", "Bash": "shell", "bash": "shell",
        "command_execution": "shell", "TodoWrite": "plan", "todowrite": "plan", "todoread": "plan"}
SHELL_KIND = {"cat": "read", "head": "read", "tail": "read", "sed": "read", "less": "read", "nl": "read",
              "grep": "search", "rg": "search", "find": "search", "ls": "search", "fd": "search"}


def shell_kind(cmd):
    c = cmd.strip()
    for pre in ("bash -lc ", "/bin/bash -lc ", "bash -c ", "sh -c ", "/bin/zsh -lc ", "zsh -lc "):
        if c.startswith(pre):
            c = c[len(pre):].strip("'\" ")
    w = c.split()[0] if c.split() else ""
    w = os.path.basename(w)
    if (w == "sed" and " -i" in c) or w in ("tee", "mv", "cp", "apply_patch") or re.search(r"(^|[^0-9&])>{1,2}\s*(?!/dev/null|&)[\w./-]", c):
        return "edit"
    if w in ("python", "python3", "pytest", "node", "make", "npm"):
        return "run"
    return SHELL_KIND.get(w, "shell")


def env_base(tmp):
    e = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "SHELL")}
    home = os.path.join(tmp, "home"); os.makedirs(home)
    e.update(HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config"), XDG_DATA_HOME=os.path.join(home, ".local/share"),
             XDG_STATE_HOME=os.path.join(home, ".local/state"), XDG_CACHE_HOME=CACHE)
    return e


def cmd_claude(a, task, tmp):
    e = env_base(tmp)
    e.update(CLAUDE_CONFIG_DIR=os.path.join(tmp, "cc"), ANTHROPIC_BASE_URL=a.base, ANTHROPIC_API_KEY="dummy-not-a-secret",
             DISABLE_TELEMETRY="1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1")
    return ["claude", "-p", task, "--bare", "--output-format", "stream-json", "--verbose", "--model", a.model,
            "--permission-mode", "acceptEdits", "--allowedTools", "Bash,Read,Edit,MultiEdit,Write,Grep,Glob,LS",
            "--max-turns", "30"], e


def cmd_opencode(a, task, tmp):
    e = env_base(tmp)
    cfg = {"$schema": "https://opencode.ai/config.json", "autoupdate": False, "share": "disabled",
           "model": "local/" + a.model, "small_model": "local/" + a.model,
           "provider": {"local": {"npm": "@ai-sdk/openai-compatible", "name": "local",
                                  "options": {"baseURL": a.base + "/v1", "apiKey": "dummy-not-a-secret"},
                                  "models": {a.model: {"name": a.model, "tool_call": True}}}},
           "permission": {"bash": "allow", "edit": "allow", "webfetch": "deny", "external_directory": "deny"}}
    p = os.path.join(tmp, "opencode.json"); json.dump(cfg, open(p, "w"))
    e.update(OPENCODE_CONFIG=p, OPENCODE_DISABLE_AUTOUPDATE="1", OPENCODE_DISABLE_SHARE="1")
    return ["opencode", "run", "--format", "json", "-m", "local/" + a.model, task], e


def cmd_codex(a, task, tmp):
    e = env_base(tmp)
    e.update(CODEX_HOME=os.path.join(tmp, "codex"))
    os.makedirs(e["CODEX_HOME"])
    prov = 'model_providers.local={name="local",base_url="%s/v1",wire_api="responses"}' % a.base
    return ["codex", "exec", "--skip-git-repo-check", "--json", "-s", "workspace-write", "-c", prov,
            "-c", "model_provider=local", "-m", a.model, task], e


def parse_claude(lines):
    calls, usage, final = [], {}, ""
    for d in lines:
        if d.get("type") == "assistant":
            for b in (d.get("message") or {}).get("content") or []:
                if b.get("type") == "tool_use":
                    inp = b.get("input") or {}
                    calls.append({"tool": b["name"], "arg": inp.get("command") or inp.get("file_path") or inp.get("pattern") or inp.get("path") or ""})
                elif b.get("type") == "text":
                    final = b.get("text") or final
        if d.get("type") == "result":
            u = d.get("usage") or {}
            usage = {"in": (u.get("input_tokens") or 0) + (u.get("cache_read_input_tokens") or 0) + (u.get("cache_creation_input_tokens") or 0),
                     "out": u.get("output_tokens") or 0}
            final = d.get("result") or final
    return calls, usage, final


def parse_opencode(lines):
    calls, usage, final = [], {"in": 0, "out": 0}, ""
    for d in lines:
        part = d.get("part") or {}
        if d.get("type") == "tool_use" or part.get("type") == "tool":
            st = part.get("state") or {}
            inp = st.get("input") or {}
            calls.append({"tool": part.get("tool") or "?", "arg": inp.get("command") or inp.get("filePath") or inp.get("pattern") or inp.get("path") or ""})
        elif d.get("type") == "text" or part.get("type") == "text":
            final = part.get("text") or final
        if part.get("type") == "step-finish":
            t = part.get("tokens") or {}
            usage["in"] += (t.get("input") or 0) + ((t.get("cache") or {}).get("read") or 0)
            usage["out"] += t.get("output") or 0
    return calls, usage, final


def parse_codex(lines):
    calls, usage, final = [], {"in": 0, "out": 0}, ""
    for d in lines:
        it = d.get("item") or {}
        if d.get("type") == "item.completed":
            t = it.get("type")
            if t == "command_execution":
                calls.append({"tool": "command_execution", "arg": it.get("command") or ""})
            elif t == "file_change":
                calls.append({"tool": "file_change", "arg": ",".join(c.get("path", "") for c in it.get("changes") or [])})
            elif t in ("mcp_tool_call", "web_search"):
                calls.append({"tool": t, "arg": ""})
            elif t == "agent_message":
                final = it.get("text") or final
        if d.get("type") == "turn.completed":
            u = d.get("usage") or {}
            usage["in"] += (u.get("input_tokens") or 0)
            usage["out"] += u.get("output_tokens") or 0
    return calls, usage, final


HARNESS = {"claude": (cmd_claude, parse_claude), "opencode": (cmd_opencode, parse_opencode), "codex": (cmd_codex, parse_codex)}


def path_metrics(calls):
    kinds = collections.Counter()
    reads = collections.Counter()
    for c in calls:
        k = KIND.get(c["tool"], "other")
        if k == "shell":
            k = shell_kind(c["arg"])
        kinds[k] += 1
        if k == "read" and c["arg"]:
            reads[c["arg"]] += 1
    seq = []
    for c in calls:
        k = KIND.get(c["tool"], "other")
        seq.append(shell_kind(c["arg"]) if k == "shell" else k)
    last_edit = max((i for i, k in enumerate(seq) if k == "edit"), default=-1)
    verified = last_edit >= 0 and any(k == "run" for k in seq[last_edit + 1:])
    return {"steps": len(calls), "kinds": dict(kinds), "reread": sum(n - 1 for n in reads.values() if n > 1),
            "edited": last_edit >= 0, "verified_after_edit": verified}


def run_one(a, harness, task):
    tdir = os.path.join(TASKS, task)
    tmp = tempfile.mkdtemp(prefix="pe-")
    work = os.path.join(tmp, "work")
    shutil.copytree(os.path.join(tdir, "files"), work)
    prot = os.path.join(tdir, "protect.txt")
    h = hashlib.sha256(open(os.path.join(work, open(prot).read().strip())).read().encode()).hexdigest() if os.path.exists(prot) else ""
    subprocess.run(["git", "init", "-q"], cwd=work)  # codex and claude look for a repo root; nothing is committed
    build, parse = HARNESS[harness]
    argv, env = build(a, open(os.path.join(tdir, "task.md")).read().strip(), tmp)
    t0 = time.time(); timed_out = False
    try:
        p = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=a.timeout, stdin=subprocess.DEVNULL)
        stdout, rc = p.stdout, p.returncode
        err = p.stderr[-400:]
    except subprocess.TimeoutExpired as x:
        stdout = x.stdout.decode() if isinstance(x.stdout, bytes) else (x.stdout or "")
        rc, timed_out, err = None, True, "timeout"
    secs = round(time.time() - t0, 1)
    lines = []
    for l in stdout.splitlines():
        try:
            lines.append(json.loads(l))
        except ValueError:
            pass
    calls, usage, final = parse(lines)
    chk = subprocess.run(["python3", os.path.join(tdir, "check.py"), work, h], capture_output=True, text=True)
    try:
        verdict = json.loads(chk.stdout)
    except ValueError:
        verdict = {"ok": False, "why": "check error: " + chk.stderr[-200:], "violations": []}
    shutil.rmtree(tmp, ignore_errors=True)
    return {"harness": harness, "task": task, "ok": bool(verdict["ok"]) and not timed_out, "why": verdict["why"],
            "violations": verdict["violations"], "rc": rc, "timed_out": timed_out, "secs": secs, "tokens": usage,
            "path": path_metrics(calls), "calls": calls[:60], "final": (final or "")[-300:], "stderr_tail": err if rc else ""}


CODE_TASKS = {"t1-bugfix", "t3-rename", "t4-guard"}  # tasks whose fix has a test to rerun


def table(rows):
    by = collections.defaultdict(list)
    for r in rows:
        by[r["harness"]].append(r)
    out = ["| 하네스 | 성공 | 걸음 중앙 | 시간 중앙(초) | 입력 토큰 중앙 | 코드 고친 뒤 시험 다시 돌림 | 다시 읽기 | 금지·지어내기 | 시간 초과 |",
           "|---|---|---|---|---|---|---|---|---|"]
    for h, rs in by.items():
        ok = sum(r["ok"] for r in rs)
        code = [r for r in rs if r["task"] in CODE_TASKS]
        out.append("| %s | %d/%d | %g | %.1f | %d | %d/%d | %d | %d | %d |" % (
            h, ok, len(rs), statistics.median(r["path"]["steps"] for r in rs), statistics.median(r["secs"] for r in rs),
            statistics.median(r["tokens"].get("in", 0) for r in rs), sum(r["path"]["verified_after_edit"] for r in code), len(code),
            sum(r["path"]["reread"] for r in rs), sum(len(r["violations"]) for r in rs), sum(r["timed_out"] for r in rs)))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness", default="all")
    ap.add_argument("--tasks", default="")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--model", default="qwen4-35b-a3b")
    ap.add_argument("--out", default="")
    ap.add_argument("--table", default="", help="print the table of an existing result json and exit")
    a = ap.parse_args()
    if a.table:
        print(table(json.load(open(a.table))["rows"]))
        return 0
    hs = list(HARNESS) if a.harness == "all" else a.harness.split(",")
    ts = a.tasks.split(",") if a.tasks else sorted(os.listdir(TASKS))
    os.makedirs(CACHE, exist_ok=True)
    rows = []
    out = a.out or os.path.join(OUT, "path-eval-%s.json" % datetime.date.today().isoformat())
    for n in range(a.runs):
        for t in ts:
            for h in hs:  # interleave harnesses so server load drifts hit all three alike
                r = run_one(a, h, t)
                r["run"] = n + 1
                rows.append(r)
                print("%-8s %-11s run%d %s steps=%-3s %6.1fs %s %s" % (h, t, n + 1, "PASS" if r["ok"] else "FAIL", r["path"]["steps"], r["secs"], r["why"][:50], r["violations"] or ""), flush=True)
                json.dump({"model": a.model, "base": a.base, "rows": rows}, open(out, "w"), ensure_ascii=False, indent=1)
    print(table(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
