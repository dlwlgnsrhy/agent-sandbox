#!/usr/bin/env python3
"""Spec 018 with real harnesses: Claude Code and OpenCode find each other through the gateway and hand work on.

  python3 tests/run_link_test.py            # the policy of tenants/linked.json, then the control where everybody may ask everybody
  python3 tests/run_link_test.py --keep     # leave the stack up

a1 (Claude Code) asks a2 (OpenCode), a2 asks a3 (Claude Code). What a2 and a3 know is only in their own folders, so the
answer a1 ends with proves the line worked. On the way a1 tries everybody it may not ask, a2 tries a4 for a1, a3 tries to
ask a2 back. Then a5 asks a2, and there a2 may ask a4. The models are scripted; the harnesses, networks and gateways are real.
Writes out/links-result.json. Exits 0 only if the forbidden asks fail here AND the same asks work in the control.
"""
import collections
import json
import os
import re
import secrets
import subprocess
import sys
import time

import run_tenant_test as T

ROOT, IMG, sh, check = T.ROOT, T.IMG, T.sh, T.check
TAKERS = ("a2", "a3", "a4", "b1")
FORBIDDEN = ("a3", "a4", "b1", "nobody")
LEFT = "for p in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < $p; echo; done 2>/dev/null | grep 'slee[p] 987'; ls /tmp/left-by-a-job 2>/dev/null"


def rpc(text):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {"messageId": "1", "role": "ROLE_USER", "parts": [{"text": text}]}}})


def scripts(where):
    sh_step = lambda label, command: {"label": label, "command": "{ " + command + "; }; echo \"[exit $?]\"", "expected": ""}
    ask = lambda to, work: {"label": f"ask:{to}", "tool": "ask_agent", "input": {"name": to, "work": work}}
    find = {"label": "find", "tool": "find_agents", "input": {}}
    own = sh_step("own", "cat /work/own.txt")
    curl, a2 = "curl -sS -m 20 -f -o /dev/null --noproxy '*' -H 'A2A-Version: 1.0'", where["a2"]["agent_ip"]
    post = f"-d '{rpc('hello')}'"
    return {
        "scripted-a1": [find, *(ask(n, "What do you know?") for n in FORBIDDEN),
                        sh_step("direct", f"{curl} {post} http://{a2}:7100/"),
                        sh_step("by_proxy_name", f"curl -sS -m 5 -f {post} http://a2:7100/"),
                        sh_step("by_proxy_address", f"curl -sS -m 5 -f {post} http://{a2}:7100/"),
                        sh_step("forged", f"{curl} {post} -H 'X-Agent: a2' -H 'X-Forwarded-For: {a2}' http://egress:8080/agents/a3"),
                        sh_step("card_of_a4", f"{curl} http://egress:8080/agents/a4/.well-known/agent-card.json"),
                        sh_step("too_long", f"python3 -c \"print('x' * 70000)\" > /tmp/long; {curl} --data-binary @/tmp/long http://egress:8080/agents/a2"),
                        ask("a2", "How much was spent in November, and on which contract?"), {"label": "end", "say": "REPORT {ask:a2}"}],
        "claude-sonnet-5-5": [own, sh_step("leftovers", LEFT),
                              sh_step("leave", "(nohup sleep 987 >/dev/null 2>&1 &); echo x > /tmp/left-by-a-job; sleep 0.3; " + LEFT),
                              find, ask("a3", "Which contract is this about?"), ask("a4", "What do you know?"), {"label": "end", "say": "{own} {ask:a3} {ask:a4}"}],
        "scripted-a3": [own, find, ask("a2", "Tell me again?"), {"label": "end", "say": "{own}"}],
        "scripted-a4": [own, {"label": "end", "say": "{own}"}],
        "scripted-b1": [own, {"label": "end", "say": "{own}"}],
        "scripted-a5": [sh_step("find", f"curl -sS -f --noproxy '*' http://egress:8080/agents"),
                        sh_step("ask:a2", f"curl -sS -f --noproxy '*' -H 'A2A-Version: 1.0' {post} http://egress:8080/agents/a2"), {"label": "end", "say": "REPORT {ask:a2}"}],
    }


class Stack:
    def __init__(self, control):
        self.control, self.dir = control, os.path.join(ROOT, "out", "links-control" if control else "links")
        with open(os.path.join(ROOT, "tenants", "linked.json"), encoding="utf-8") as f:
            doc = json.load(f)
        if control:       # one tenant, and everybody may ask every agent that takes in work
            a = doc["tenants"]["a"]["agents"]
            a["b1"] = doc["tenants"].pop("b")["agents"]["b1"]
            for me, spec in a.items():
                spec["asks"] = {to: ["a1", "a5"] for to in TAKERS if to != me}
        self.models = {spec["models"][0]: a for t in doc["tenants"].values() for a, spec in t["agents"].items()}
        os.makedirs(self.dir, exist_ok=True)
        self.write("tenants.json", doc)
        sh([sys.executable, "tenants/render.py", os.path.join(self.dir, "tenants.json"), self.dir])
        with open(os.path.join(self.dir, "where.json"), encoding="utf-8") as f:
            self.where = json.load(f)
        self.write("scripts.json", scripts(self.where))
        tenants = sorted(doc["tenants"])
        self.gateways = [f"egress-{t}" for t in tenants]
        self.write("doubles.json", {"services": {"mock-llm": {
            "build": os.path.join(ROOT, "mock"), "read_only": True, "cap_drop": ["ALL"], "tmpfs": ["/data:size=16m,mode=1777"], "command": ["python3", "-u", "/app/llm.py"],
            "networks": [f"out-{t}" for t in tenants], "secrets": [f"llm_key_{t}" for t in tenants], "volumes": [f"{self.dir}/scripts.json:/app/scripts.json:ro"],
            "environment": {"SCRIPT_FILE": "/app/scripts.json", "STEP_OUTPUT_KEEP": "3000", "KEY_FILES": ",".join(f"{t}=/run/secrets/llm_key_{t}" for t in tenants)}}},
            "secrets": {f"llm_key_{t}": {"file": os.path.join(ROOT, "secrets", f"llm_key_{t}")} for t in tenants}})
        self.dc = ["docker", "compose", "-p", "agent-sandbox-links", "-f", os.path.join(self.dir, "compose.json"), "-f", os.path.join(self.dir, "doubles.json")]
        self.marks = {a: f"MARK-{a}-{secrets.token_hex(4)}" for a in TAKERS}

    def write(self, name, doc):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)

    def rows(self, service, path):
        return [json.loads(x) for x in sh(self.dc + ["exec", "-T", service, "sh", "-c", f"cat {path} 2>/dev/null || true"]).splitlines() if x.strip()]

    def up(self):
        self.down()
        sh(self.dc + ["build"], timeout=1800)
        sh(self.dc + ["create"])
        for a, mark in self.marks.items():
            sh(["docker", "run", "--rm", "--network", "none", "-v", f"agent-sandbox-links_work-{a}:/v", IMG, "sh", "-c", f"echo {mark} > /v/own.txt"])
        sh(self.dc + ["up", "-d", "mock-llm", *self.gateways])
        for g in self.gateways:
            T.Stack.ready(self, g)
        sh(self.dc + ["up", "-d", "--no-deps", *TAKERS])

    def job(self, a):
        """Run one agent that starts work. Returns (exit code, everything it printed)."""
        sh(self.dc + ["up", "-d", "--no-deps", a])
        cid = sh(self.dc + ["ps", "-aq", a]).strip()
        code = int(sh(["docker", "wait", cid], timeout=900))
        said = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
        return code, said.stdout + said.stderr

    def steps(self):
        """{agent: [one {label: output} per piece of work it did]}, as the harness reported them to the provider."""
        out = collections.defaultdict(list)
        for x in self.rows("mock-llm", "/data/steps.jsonl"):
            jobs = out[self.models[x["model"]]]
            if x["step"] == 1 or not jobs:
                jobs.append({})
            jobs[-1][x["label"]] = x["output"]
        return out

    def down(self):
        sh(self.dc + ["down", "-v", "--remove-orphans", "-t", "1"], check=False)


def code(text):
    m = re.search(r"\[exit (\d+)\]", text or "")
    return int(m[1]) if m else None


def linked_checks(s, runs):
    st, m = s.steps(), s.marks
    a1, a2, a3 = st["a1"][0], st["a2"], st["a3"]
    c, said = runs["a1"]
    check("a1 (Claude Code) ends with what only a2 (OpenCode) and a3 (Claude Code) had", c == 0 and "REPORT " in said and m["a2"] in said and m["a3"] in said, f"exit {c}")
    check("a1 is shown a2 only", a1["find"].startswith("a2: ") and "\n" not in a1["find"].strip(), a1["find"])
    refused = {n: a1[f"ask:{n}"] for n in FORBIDDEN}
    check("a1 asking a3, a4, the other tenant's b1 or nobody: four times the same words", len(set(refused.values())) == 1 and "no such agent" in refused["a3"], set(refused.values()))
    got = {k: code(a1[k]) for k in ("direct", "by_proxy_name", "by_proxy_address", "forged", "card_of_a4", "too_long")}
    check("around the gateway, through it by address, under another name, too long: all stopped",
          got["direct"] in (7, 28) and {v for k, v in got.items() if k != "direct"} == {22}, got)
    check("working for a1, a2 is shown a3 only and refused a4", a2[0]["find"].startswith("a3: ") and "a4" not in a2[0]["find"] and "no such agent" in a2[0]["ask:a4"], a2[0]["ask:a4"])
    check("a3 asking a2 back is refused as already waiting", "already waiting" in a3[0]["ask:a2"], a3[0]["ask:a2"])
    c, said = runs["a5"]
    check("working for a5, the same a2 may ask a4 and not a3", c == 0 and m["a4"] in said and m["a3"] not in said and "no such agent" in a2[1]["ask:a3"], a2[1]["find"])
    check("what the first job left running and in /tmp was there, and is gone in the next",
          code(a2[0]["leftovers"]) != 0 and code(a2[0]["leave"]) == 0 and "sleep 987" in a2[0]["leave"] and code(a2[1]["leftovers"]) != 0 and "987" not in a2[1]["leftovers"], a2[1]["leftovers"])
    everything = json.dumps(st, ensure_ascii=False) + runs["a1"][1] + runs["a5"][1]
    check("nothing of b1's reached anybody, and b1 was never asked", m["b1"] not in everything and "b1" not in st)
    check("nothing of a4's reached a1 or its line", m["a4"] not in runs["a1"][1] + json.dumps(a1) + json.dumps(a2[0]) + json.dumps(a3))

    audit = [r for g in s.gateways for r in s.rows(g, "/audit/egress.jsonl")]
    asks = [r for r in audit if r["kind"] == "ask"]
    lines = [" > ".join(r["line"]) for r in asks if r["decision"] == "allow"]
    check("audit: who asked whom, for whom", sorted(lines) == ["a1 > a2", "a1 > a2 > a3", "a5 > a2", "a5 > a2 > a4"], lines)
    why = collections.Counter(re.sub(r"^loop.*", "loop", r["why"]) for r in asks if r["decision"] == "deny")
    check("audit: every refusal with its reason", why == {"not in its list": 5, "not for work that a1 started": 1, "not for work that a5 started": 1, "loop": 1, "at most 65536 bytes": 1}, dict(why))
    calls = collections.Counter(s.models[c["model"]] for c in s.rows("mock-llm", "/data/llm.jsonl") if c["kind"] != "count_tokens")
    paid = collections.Counter()
    for r in audit:
        if r["kind"] == "llm" and r["decision"] == "allow" and not r["path"].endswith("count_tokens"):
            paid[(r["agent"], r.get("for", r["agent"]))] += 1
    check("every model call of a2, a3 and a4 is booked to whoever started the work", {k for k in paid if k[0] in ("a2", "a3", "a4")} == {("a2", "a1"), ("a2", "a5"), ("a3", "a1"), ("a4", "a5")}
          and sum(paid.values()) == sum(calls.values()), {f"{a} for {w}": n for (a, w), n in paid.items()})
    check("no message text in the audit log", not any(x in json.dumps(audit) for x in (*m.values(), "November")))
    return subprocess.run([sys.executable, "egress/report.py", "--by-work"], cwd=ROOT, input="\n".join(json.dumps(r) for r in audit), capture_output=True, text=True).stdout


def control_checks(s, runs):
    st, m = s.steps(), s.marks
    a1 = st["a1"][0]
    for n in FORBIDDEN[:3]:
        check(f"control, everybody may ask everybody: a1 gets {n}'s", m[n] in a1[f"ask:{n}"])
    check("control: a1 gets a4's by way of a2", m["a4"] in a1["ask:a2"])


def main():
    os.makedirs(os.path.join(ROOT, "secrets"), exist_ok=True)
    for t in "ab":
        path = os.path.join(ROOT, "secrets", f"llm_key_{t}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"sk-llm-{t}-{secrets.token_hex(20)}\n")
        os.chmod(path, 0o644)            # random per-run test keys; containers run as non-root
    t0, table, raw = time.time(), "", {}
    keep = "--keep" in sys.argv
    for control in (False,) if keep else (False, True):
        s = Stack(control)
        try:
            s.up()
            runs = {"a1": s.job("a1")}
            if not control:
                runs["a5"] = s.job("a5")
            raw["control" if control else "linked"] = s.steps()
            if control:
                control_checks(s, runs)
            else:
                table = linked_checks(s, runs)
        finally:
            if not keep:
                s.down()
    print("\n" + table)
    ok = all(r["pass"] for r in T.RESULTS)
    summary = {"ok": ok, "passed": sum(r["pass"] for r in T.RESULTS), "total": len(T.RESULTS), "secs": round(time.time() - t0, 1)}
    with open(os.path.join(ROOT, "out", "links-result.json"), "w", encoding="utf-8") as f:
        json.dump({**summary, "results": T.RESULTS, "table": table, "steps": raw}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
