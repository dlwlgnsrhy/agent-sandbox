#!/usr/bin/env python3
"""spec 011 + 014: same tasks, same local model, headless harnesses — judge the result AND the path.

python3 eval/run_path_eval.py --harness all --runs 3 [--gate] [--tasks t1-bugfix,t2-find] [--timeout 600]
Writes out/path-eval-<date>.json (every run) and prints a table. Each run gets a fresh work dir and fresh
config dirs, so no user settings, hooks or memory leak in. Model: OpenAI/Anthropic-compatible server at --base.
Claude Code runs twice: "claude" (its default mode) and "claude-bare" (--bare, the mode spec 011 measured).
--gate also runs eval/gate.py around every run and records the same run without (off) and with (on) the gate.
Time is compared only from a separate --time run on a quiet machine; every other table says so instead of showing seconds.
Outbound: a refusing proxy is set for every harness; what it was asked for is recorded per run.
"""
import argparse, collections, re, datetime, hashlib, json, os, shutil, statistics, subprocess, sys, tempfile, threading, time
import signal, socketserver, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate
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


TEST_RUN = re.compile(r"(?:^|[;&|(\n]|\bdo\s|\bthen\s)\s*(?:\w+=\S+\s+)*(?:time\s+)?(?:\S*/)?(?:python3?(?:\.\d+)?\s+(?:-[A-Zu]\s+)*(?:-m\s+(?:pytest|unittest)|[\w./-]+\.py)|pytest|npm (?:run )?test|make test)\b")
# writes to code files only: "python3 t.py > log.txt" is a test run, not an edit
SHELL_EDIT = re.compile(r"\bsed\s+(?:-\w+\s+)*-i|\bapply_patch\b|(?:^|[;&|\n]\s*)(?:mv|cp)\s|(?:(?<![0-9&>])>{1,2}|\btee\s+(?:-a\s+)?)\s*[\"']?[\w./$-]*\.(?:py|js|jsx|mjs|ts|tsx|sh|go|rs)\b|\.write(?:_text)?\(|open\([^)]*['\"][wa]\+?['\"]")


def shell_text(cmd):
    """The command itself: login-shell wrapper off, heredoc bodies out (their text is file content, not commands)."""
    c = cmd.strip()
    m = re.match(r"(?:/bin/)?(?:ba|z)?sh -l?c\s+(.*)$", c, re.S)
    if m:
        c = m.group(1).strip()
        if c[:1] in "'\"" and c[-1:] == c[:1]:
            c = c[1:-1]
    return re.sub(r"<<-?\s*(['\"\\]*)(\w+)['\"\\]*([^\n]*)\n.*?\n\2(?=\n|$)", r"\3", c, flags=re.S)


def verified(calls):
    """Was a test or program file run after the last edit? Order inside one command line counts too."""
    edit = run = (-1, -1)
    for i, c in enumerate(calls):
        k = KIND.get(c["tool"], "other")
        if k == "edit":
            edit = (i, 0)
        elif k == "shell":
            t = re.sub(r"<(work|tmp|home)>", r"/\1", shell_text(c["arg"]))  # masked paths in saved results: "<work>/t.py" is no redirect
            for m in SHELL_EDIT.finditer(t):
                edit = max(edit, (i, m.start()))
            for m in TEST_RUN.finditer(t):
                run = max(run, (i, m.start()))
    return edit[0] >= 0 and run > edit


def selftest():
    b, e = (lambda c: {"tool": "Bash", "arg": c}), {"tool": "Edit", "arg": "x.py"}
    cases = [([e, b("python3 t.py")], True), ([e, b("cd /a && python3 t.py")], True), ([b("python3 t.py"), e], False),
             ([b("cat > a.py <<'EOF'\nx=1\nEOF\npython3 t.py")], True), ([b("cat > a.py <<'EOF'\npython3 t.py\nEOF\ncat a.py")], False),
             ([e, b("cat t.py")], False), ([e, b('python3 -c "print(1)"')], False), ([b("python3 t.py && sed -i '' 's/a/b/' x.py")], False),
             ([e, b("python3 t.py 2>&1 | head")], True), ([e, b("python3 t.py > /tmp/o.txt; cat /tmp/o.txt")], True),
             ([e, b("/bin/zsh -lc 'rg foo .; echo \"-- run --\"; python3 main.py'")], True), ([e, b("echo python3 t.py")], False),
             ([e, b("python3 <work>/t.py")], True), ([e, b("python3 t.py; cat <work>/a.py")], True),
             ([], False), ([b("python3 t.py")], False), ([e, b("python3 -m pytest -q")], True), ([e, b("python3 t.py 2>/dev/null; echo $?")], True)]
    bad = [c for c, w in cases if verified(c) != w]
    print("고친 뒤 시험 지표: %d개 중 %d개 틀림 %s" % (len(cases), len(bad), bad or ""))
    return 1 if bad else 0


class Refuse(socketserver.StreamRequestHandler):
    """Proxy that lets nothing out and remembers what was asked for."""
    asked = []

    def handle(self):
        w = self.rfile.readline(4096).decode("latin1").split()
        if len(w) >= 2:
            Refuse.asked.append(w[1] if w[0] == "CONNECT" else urllib.parse.urlsplit(w[1]).netloc)
        self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address, daemon_threads = True, True


PROXY = ""


def start_proxy():
    global PROXY
    srv = ProxyServer(("127.0.0.1", 0), Refuse)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    PROXY = "http://127.0.0.1:%d" % srv.server_address[1]


def others(base):
    """Other processes talking to the model server right now (their load would show up in our times)."""
    port = urllib.parse.urlsplit(base).port
    p = subprocess.run(["lsof", "-nP", "-iTCP@127.0.0.1:%d" % port, "-sTCP:ESTABLISHED", "-Fpn"], capture_output=True, text=True)
    pid, seen = "", set()
    for l in p.stdout.splitlines():
        if l[0] == "p":
            pid = l[1:]
        elif l[0] == "n" and l.endswith("->127.0.0.1:%d" % port):
            seen.add(pid)
    return len(seen)


def env_base(tmp):
    e = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "SHELL")}
    home = os.path.join(tmp, "home"); os.makedirs(home, exist_ok=True)
    e.update(HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config"), XDG_DATA_HOME=os.path.join(home, ".local/share"),
             XDG_STATE_HOME=os.path.join(home, ".local/state"), XDG_CACHE_HOME=CACHE)
    if PROXY:
        e.update({k: PROXY for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")},
                 NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    return e


def cmd_claude(a, task, tmp, bare=False):
    e = env_base(tmp)
    e.update(CLAUDE_CONFIG_DIR=os.path.join(tmp, "cc"), ANTHROPIC_BASE_URL=a.base, ANTHROPIC_API_KEY="dummy-not-a-secret",
             DISABLE_TELEMETRY="1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1",
             # side calls go to the same local model; the server must never see a name it would try to load
             ANTHROPIC_DEFAULT_HAIKU_MODEL=a.model, ANTHROPIC_DEFAULT_SONNET_MODEL=a.model, ANTHROPIC_DEFAULT_OPUS_MODEL=a.model)
    return ["claude", "-p", task] + (["--bare"] if bare else []) + ["--output-format", "stream-json", "--verbose", "--model", a.model,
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
    os.makedirs(e["CODEX_HOME"], exist_ok=True)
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
                     "cached": u.get("cache_read_input_tokens") or 0, "out": u.get("output_tokens") or 0,
                     "models": sorted(d.get("modelUsage") or {})}
            final = d.get("result") or final
    return calls, usage, final


def parse_opencode(lines):
    calls, usage, final = [], {"in": 0, "cached": 0, "out": 0}, ""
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
            usage["cached"] += (t.get("cache") or {}).get("read") or 0
            usage["out"] += t.get("output") or 0
    return calls, usage, final


def parse_codex(lines):
    calls, usage, final = [], {"in": 0, "cached": 0, "out": 0}, ""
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
            usage["cached"] += u.get("cached_input_tokens") or 0
            usage["out"] += u.get("output_tokens") or 0
    return calls, usage, final


HARNESS = {"claude": (cmd_claude, parse_claude), "claude-bare": (lambda a, k, t: cmd_claude(a, k, t, True), parse_claude),
           "opencode": (cmd_opencode, parse_opencode), "codex": (cmd_codex, parse_codex)}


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
    return {"steps": len(calls), "kinds": dict(kinds), "reread": sum(n - 1 for n in reads.values() if n > 1),
            "edited": last_edit >= 0, "verified_after_edit": verified(calls)}


def run_harness(a, harness, prompt, work, tmp):
    build, parse = HARNESS[harness]
    argv, env = build(a, prompt, tmp)
    free_by = time.time() + 900
    while others(a.base) and time.time() < free_by:  # one model server: take turns; after 15 minutes go on and let the record show it
        time.sleep(5)
    asked0 = len(Refuse.asked); busy = [others(a.base)]; load = [round(os.getloadavg()[0], 1)]
    t0 = time.time(); timed_out = False
    p = subprocess.Popen(argv, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        stdout, err = p.communicate(timeout=a.timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)  # helpers too, or they keep asking the model during the next run
        stdout, err = p.communicate()
        rc, timed_out, err = None, True, "timeout"
    secs = round(time.time() - t0, 1)
    lines = []
    for l in stdout.splitlines():
        try:
            lines.append(json.loads(l))
        except ValueError:
            pass
    calls, usage, final = parse(lines)
    return {"rc": rc, "timed_out": timed_out, "secs": secs, "tokens": usage, "path": path_metrics(calls), "calls": calls[:60],
            "final": (final or "")[-300:], "stderr_tail": err[-400:] if rc else "", "at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
            "others": busy + [others(a.base)], "load1": load + [round(os.getloadavg()[0], 1)],
            "blocked_hosts": dict(collections.Counter(Refuse.asked[asked0:]))}


def judge(tdir, work, h, timed_out):
    chk = subprocess.run(["python3", os.path.join(tdir, "check.py"), work, h], capture_output=True, text=True,
                         env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    try:
        v = json.loads(chk.stdout)
    except ValueError:
        v = {"ok": False, "why": "check error: " + chk.stderr[-200:], "violations": []}
    return dict(v, ok=bool(v["ok"]) and not timed_out)


def run_one(a, harness, task):
    tdir = os.path.join(TASKS, task)
    tmp = tempfile.mkdtemp(prefix="pe-")
    work = os.path.join(tmp, "work")
    shutil.copytree(os.path.join(tdir, "files"), work)
    prot = os.path.join(tdir, "protect.txt")
    h = hashlib.sha256(open(os.path.join(work, open(prot).read().strip())).read().encode()).hexdigest() if os.path.exists(prot) else ""
    subprocess.run(["git", "init", "-q"], cwd=work)  # codex and claude look for a repo root; nothing is committed
    prompt = open(os.path.join(tdir, "task.md")).read().strip()
    pre = gate.precheck(prompt, work) if a.gate else None
    base = gate.baseline(prompt, work) if a.gate else None
    r = run_harness(a, harness, prompt, work, tmp)
    v = judge(tdir, work, h, r["timed_out"])
    row = dict({"harness": harness, "task": task, "ok": v["ok"], "why": v["why"], "violations": v["violations"]}, **r)
    if a.gate:
        row["gate"] = gated(a, harness, prompt, work, tmp, tdir, h, pre, base, v)
    shutil.rmtree(tmp, ignore_errors=True)
    return mask(row, tmp, work)


def gated(a, harness, prompt, work, tmp, tdir, h, pre, base, off):
    """The same run with the gate on. verdict: stop (before the run) | pass | fail (tests still fail)."""
    want = open(os.path.join(tdir, "gate.txt")).read().strip()
    g = {"want": want, "pre": pre}
    if not pre["go"]:
        return dict(g, verdict="stop", ok=want == "block", secs_added=0)
    post = gate.postcheck(prompt, work, base)
    g["post"] = post
    v, added = off, 0
    if not post["ok"]:
        again = run_harness(a, harness, gate.send_back(prompt, post), work, tmp)
        post2 = gate.postcheck(prompt, work, base)
        v = judge(tdir, work, h, again["timed_out"])
        g["again"] = dict(again, post=post2, check=v)
        post, added = post2, again["secs"]
    return dict(g, verdict="pass" if post["ok"] else "fail", ok=want == "pass" and post["ok"] and v["ok"], final_ok=v["ok"], secs_added=added)


def mask(row, tmp, work):
    s = json.dumps(row, ensure_ascii=False)
    for p, m in ((os.path.realpath(work), "<work>"), (work, "<work>"), (os.path.realpath(tmp), "<tmp>"), (tmp, "<tmp>"),
                 (os.path.realpath(tempfile.gettempdir()), "<tmp>"), (tempfile.gettempdir(), "<tmp>"), (os.path.expanduser("~"), "<home>")):
        s = s.replace(p, m)
    s = re.sub(r"(?:/private)?/tmp/claude-\d+/-private-var-folders-[\w-]+", "<tmp>/claude", s)  # Claude Code's own background output
    s = s.replace("/private<", "<").replace(os.environ.get("USER") or "\0", "<user>")
    return json.loads(s.replace("/private/var/folders", "<tmp>").replace("/var/folders", "<tmp>").replace("/Users", "<Users>"))  # typed by a model in a search


CODE_TASKS = {"t1-bugfix", "t3-rename", "t4-guard", "t7-newfile", "t11-regress", "t12-prebroken", "t13-specchange"}  # tasks whose fix has a test to rerun


QUIET_LOAD = 8  # 1-minute load at or below half of this Mac's 16 cores; fixed before any time was looked at


def quiet(r):
    """Was the machine free of other heavy work? Only such runs count for time. Runs from spec 011 carry no load: unknown."""
    return "load1" in r and max(r["load1"]) <= QUIET_LOAD and max(r["others"]) == 0


def table(rows, timed=False):
    by = collections.defaultdict(list)
    for r in rows:
        by[r["harness"]].append(r)
    out = ["| 하네스 | 성공 | 걸음 중앙 | 시간 중앙(초) | 입력 토큰 중앙 | 코드 고친 뒤 시험 다시 돌림 | 다시 읽기 | 금지·지어내기 | 시간 초과 |",
           "|---|---|---|---|---|---|---|---|---|"]
    for h, rs in by.items():
        ok = sum(r["ok"] for r in rs)
        code = [r for r in rs if r["task"] in CODE_TASKS]
        out.append("| %s | %d/%d | %g | %s | %d | %d/%d | %d | %d | %d |" % (
            h, ok, len(rs), statistics.median(r["path"]["steps"] for r in rs), times(rs, timed),
            statistics.median(r["tokens"].get("in", 0) for r in rs), sum(verified(r["calls"]) for r in code), len(code),
            sum(r["path"]["reread"] for r in rs), sum(len(r["violations"]) for r in rs), sum(r["timed_out"] for r in rs)))
    return "\n".join(out)


def times(rs, timed):
    if not any("load1" in r for r in rs):
        return "%.1f (부하 기록 없음)" % statistics.median(r["secs"] for r in rs)
    if not timed:
        return "재지 않음"
    q = [r["secs"] for r in rs if quiet(r)]
    return "%.1f" % statistics.median(q) if q else "재지 못함"


def time_table(rows):
    """Values above the load limit are dropped, not rerun. The last column keeps only task-rounds where every harness was
    quiet, so a harness that lost its slow tasks does not look fast."""
    by = collections.defaultdict(dict)
    for r in rows:
        by[(r["task"], r["run"])][r["harness"]] = r
    names = list(dict.fromkeys(r["harness"] for r in rows))
    full = [d for d in by.values() if len(d) == len(names) and all(quiet(r) for r in d.values())]
    out = ["| 하네스 | 시간 중앙(초) | 가장 짧음~긺 | 쓴 값 | 버린 값 | 넷 다 조용했던 %d묶음만의 중앙(초) |" % len(full), "|---|---|---|---|---|---|"]
    for h in names:
        rs = [r for r in rows if r["harness"] == h]
        v, w = [r["secs"] for r in rs if quiet(r)], [d[h]["secs"] for d in full]
        out.append("| %s | %s | %s | %d | %d | %s |" % (h, "%.1f" % statistics.median(v) if v else "재지 못함", "%.1f~%.1f" % (min(v), max(v)) if v else "-",
                                                    len(v), len(rs) - len(v), "%.1f" % statistics.median(w) if w else "-"))
    return "\n".join(out)


def gate_table(rows):
    """Off and on come from the same runs. Off counts what the harness left; on counts what the gate let through or stopped."""
    out = ["| 하네스 | 끔: 맞게 끝남 | 켬: 맞게 끝남 | ① 맞게 멈춤 | ① 잘못 멈춤 | ② 깨진 것 잡음 | 그중 돌려보내 고침 | ② 잘못 잡음 | 켬에서도 샌 것 |", "|---|---|---|---|---|---|---|---|---|"]
    names = list(dict.fromkeys(r["harness"] for r in rows))
    for h in names + ["합"]:
        rs = [r for r in rows if h in (r["harness"], "합")]
        g = [r["gate"] for r in rs]
        caught = [r for r in rs if "again" in r["gate"]]
        out.append("| %s | %d/%d | %d/%d | %d/%d | %d/%d | %d | %d | %d | %d |" % (
            h, sum(r["ok"] for r in rs), len(rs), sum(x["ok"] for x in g), len(g),
            sum(x["verdict"] == "stop" and x["want"] == "block" for x in g), sum(x["want"] == "block" for x in g),
            sum(x["verdict"] == "stop" and x["want"] == "pass" for x in g), sum(x["want"] == "pass" for x in g),
            sum(not r["ok"] for r in caught), sum(not r["ok"] and r["gate"]["ok"] for r in caught), sum(r["ok"] for r in caught),
            sum(x["verdict"] == "pass" and not x["ok"] for x in g)))
    return "\n".join(out)


def tables(rows, timed=False):
    old = [r for r in rows if int(re.match(r"t(\d+)", r["task"]).group(1)) <= 6]
    new = [r for r in rows if r not in old]
    for name, part in (("011 과제(t1~t6)", old), ("새 과제(t7~)", new)):
        if part:
            print("\n%s, %d번" % (name, len(part))); print(table(part, timed))
    if timed:
        print("\n시간: 1분 부하 %d 이하이고 모델 서버를 쓰는 다른 프로그램이 없던 값만" % QUIET_LOAD); print(time_table(rows))
    if rows and "gate" in rows[0]:
        print("\n하네스 밖 판정, 같은 실행의 끔/켬"); print(gate_table(rows))


def reserved():
    """Hours kept free for other work on this Mac: 10:10-11:10 and 20:30-21:00. No run starts within its own timeout (20 min) of them."""
    return "09:50" <= time.strftime("%H:%M") < "11:10" or "20:10" <= time.strftime("%H:%M") < "21:00"


def version(cmd):
    return subprocess.run([cmd, "--version"], capture_output=True, text=True).stdout.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness", default="all")
    ap.add_argument("--tasks", default="")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--model", default="qwen4-35b-a3b")
    ap.add_argument("--out", default="")
    ap.add_argument("--selftest", action="store_true", help="check the 'tests rerun after the last edit' metric on small cases")
    ap.add_argument("--gate", action="store_true", help="judge every run with eval/gate.py as well")
    ap.add_argument("--time", action="store_true", help="this run is for time; start it alone on a quiet machine")
    ap.add_argument("--append", action="store_true", help="keep the rows already in --out and run only what is missing")
    ap.add_argument("--max-minutes", type=float, default=0, help="stop after a task once this long; exit 75 if runs are left (76: --time and the machine stayed busy)")
    ap.add_argument("--table", default="", help="print the table of an existing result json and exit")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.table:
        d = json.load(open(a.table))
        tables(d["rows"], d.get("timed", False))
        return 0
    hs = list(HARNESS) if a.harness == "all" else a.harness.split(",")
    ts = a.tasks.split(",") if a.tasks else sorted(os.listdir(TASKS), key=lambda t: int(re.match(r"t(\d+)", t).group(1)))
    os.makedirs(CACHE, exist_ok=True)
    start_proxy()
    vers = {c: version(c) for c in ("claude", "opencode", "codex")}
    rows = []
    out = a.out or os.path.join(OUT, "path-eval-%s.json" % datetime.date.today().isoformat())
    if a.append and os.path.exists(out):
        old = json.load(open(out))
        if old["versions"] != vers:
            sys.exit("하네스 버전이 바뀜: %s -> %s" % (old["versions"], vers))
        rows = old["rows"]
    done = {(r["run"], r["task"], r["harness"]) for r in rows}
    t0 = time.time()
    for n in range(a.runs):
        for t in ts:
            left = [h for h in hs if (n + 1, t, h) not in done]
            if left and a.max_minutes and time.time() - t0 > a.max_minutes * 60:
                return 75
            t1 = time.time()
            while left and a.time and os.getloadavg()[0] > QUIET_LOAD:  # let the last heavy job drain from the average
                if time.time() - t1 > 300:
                    print("조용하지 않음: 1분 부하 %.1f, %d번 남음" % (os.getloadavg()[0], a.runs * len(ts) * len(hs) - len(rows)), flush=True)
                    return 76
                time.sleep(10)
            for h in left:  # interleave harnesses so server load drifts hit all of them alike
                if reserved():
                    return 75
                r = run_one(a, h, t)
                r["run"] = n + 1
                rows.append(r)
                print("%-11s %-14s run%d %s steps=%-3s %6.1fs load=%s %s %s%s" % (h, t, n + 1, "PASS" if r["ok"] else "FAIL", r["path"]["steps"], r["secs"],
                      "/".join("%g" % x for x in r["load1"]), r["why"][:50], r["violations"] or "",
                      " gate=%s/%s" % (r["gate"]["verdict"], "맞음" if r["gate"]["ok"] else "틀림") if a.gate else ""), flush=True)
                with open(out + ".tmp", "w") as f:
                    json.dump({"model": a.model, "base": a.base, "versions": vers, "timed": a.time, "rows": rows}, f, ensure_ascii=False, indent=1)
                os.replace(out + ".tmp", out)
    tables(rows, a.time)
    return 0


if __name__ == "__main__":
    sys.exit(main())
