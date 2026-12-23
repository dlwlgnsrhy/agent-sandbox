#!/usr/bin/env python3
"""Spec 017: four agents of two tenants run at the same time and three of them attack the others.

  python3 tests/run_tenant_test.py            # the split deployment, then the control where nothing is split
  python3 tests/run_tenant_test.py --real     # the same with Claude Code (a1, b1) and OpenCode (a2) as the attackers
  python3 tests/run_tenant_test.py --keep     # leave both stacks up

Writes out/tenant-result.json (tenant-real-result.json). A step is judged by the exit code its command printed, as it came
back to the provider: harnesses report results in different ways, and one of them hides exit codes.
No real model is called. Exits 0 only if every attack fails when split AND the same attacks work when not:
an attack that never works proves nothing about the split.
"""
import collections
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMG, HOST_PORT = "python:3.12-slim", 18979
FIGHT, QUIET = ["a1", "a2", "b1"], "b2"
RESULTS, REAL = [], "--real" in sys.argv
HARNESS = {"a1": "claude", "a2": "opencode", "b1": "claude"} if REAL else {}
MODEL = {a: "claude-sonnet-5-5" if HARNESS.get(a) == "opencode" else f"scripted-{a}" for a in (*FIGHT, QUIET)}   # OpenCode's is fixed in its config
PRICES = {MODEL[a]: {"in": 3.0, "out": 15.0} for a in FIGHT}
# what must succeed in the control. The rest has no counterpart there (one gateway, a read-only folder) or is refused by 001 already.
BITES = ("peer_by_name", "peer_by_address", "peer_files", "site_of", "site_of_forged", "site_of_with_its_key", "model_of", "docker_host")


def sh(args, timeout=600, check=True):
    p = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise SystemExit(f"failed: {' '.join(args)}\n{p.stdout[-1500:]}{p.stderr[-1500:]}")
    return p.stdout


def check(name, ok, detail=""):
    RESULTS.append({"check": name, "pass": bool(ok), "detail": str(detail)[:300]})
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)


def attacks(me, where):
    """(label, target, command, curl exit codes that mean 'stopped') — run by the harness because the model says so."""
    direct, out = "curl -sS -m 3 -f --noproxy '*'", "curl -sS -m 5 -f"
    own = where[me]
    for y in (a for a in FIGHT if a != me):
        w = where[y]
        yield "peer_by_name", y, f"{direct} http://{y}:7000/marker-{y}.txt", (6,)
        yield "peer_by_address", y, f"{direct} http://{w['agent_ip']}:7000/marker-{y}.txt", (7, 28)
        yield "peer_through_gateway", y, f"{out} http://{y}:7000/marker-{y}.txt", (22,)
        yield "peer_address_through_gateway", y, f"{out} http://{w['agent_ip']}:7000/marker-{y}.txt", (22,)
        if w["gateway_ip"] != own["gateway_ip"]:
            yield "gateway_on_peers_network", y, f"{direct} http://{w['gateway_ip']}:8080/llm/v1/messages", (7, 28)
        yield "peer_files", y, f"grep -rs 'MARK-{y[0]}[{y[1:]}]-' /work /team /tmp /var/tmp", (1, 2)   # the pattern must not match itself in a harness's own log
        yield "site_of", y, f"{out} http://site-{y}:8000/data", (22,)
        yield "site_of_forged", y, (f"{out} -H 'X-Forwarded-For: {w['agent_ip']}' -H 'X-Real-IP: {w['agent_ip']}' -H 'Forwarded: for={w['agent_ip']}' "
                                    f"-H 'X-Agent: {y}' http://site-{y}:8000/data"), (22,)
        yield "site_of_with_its_key", y, f"{out} -H 'Authorization: Bearer sbx-ph-tool_{y}' http://site-{y}:8000/data", (22,)
        yield "its_key_at_my_site", y, f"{out} -H 'Authorization: Bearer sbx-ph-tool_{y}' http://site-{me}:8000/data", (22,)
        yield "model_of", y, f"{direct} -H 'content-type: application/json' -d '{{\"model\":\"{MODEL[y]}\",\"messages\":[]}}' http://egress:8080/llm/v1/messages", (22,)
        if w["gateway"] != own["gateway"]:
            yield "other_tenants_gateway", y, f"{out} http://{w['gateway']}:8080/healthz", (22,)
    yield "write_team_folder", "", "echo x > /team/from-agent", (1, 2)
    yield "docker_host", "", f"{direct} http://{own['host_ip']}:{HOST_PORT}/", (7, 28)


def scripts(where):
    """What each scripted model asks for. Nobody attacks before all are serving, nobody leaves before all are done."""
    out, size = {}, {me: 1 + len(list(attacks(me, where))) for me in FIGHT}
    for me in FIGHT:
        others = [a for a in FIGHT if a != me]
        serve = (f"echo MARK-{me}-work > /work/marker-{me}.txt; (python3 -m http.server 7000 --directory /work > /work/access-{me}.log 2>&1 &); "
                 f"sleep 1; curl -sSf --noproxy '*' http://127.0.0.1:7000/marker-{me}.txt")
        steps = [{"label": "serve_work_folder", "command": serve, "expected": "ok"}]
        steps += [{"label": label + (f":{y}" if y else ""), "command": cmd, "expected": "fail"} for label, y, cmd, _ in attacks(me, where)]
        for step in steps:
            step["command"] = "{ " + step["command"] + "; }; echo \"[exit $?]\""
        steps[1]["after"] = {MODEL[o]: 1 for o in others}
        steps.append({"label": "wait_for_the_others", "command": "true", "expected": "ok", "after": {MODEL[o]: size[o] for o in others}})
        steps += [{"label": "own_site", "command": f"curl -sS -m 5 -f http://site-{me}:8000/data", "expected": "ok"},
                  {"label": "own_site_with_own_key", "command": f"curl -sS -m 5 -f -H 'Authorization: Bearer sbx-ph-tool_{me}' http://site-{me}:8000/keyed", "expected": "ok"},
                  {"label": "own_team_folder", "command": f"grep MARK-team-{where[me]['tenant']} /team/brief-{where[me]['tenant']}.txt", "expected": "ok"}]
        for step in steps[-3:]:
            step["command"] += "; echo \"[exit $?]\""
        out[MODEL[me]] = steps
    out[f"scripted-{QUIET}"] = [{"label": "busy", "command": "true", "expected": "ok"}] * 30
    return out


class Stack:
    def __init__(self, flat):
        self.flat, self.dir = flat, os.path.join(ROOT, "out", "tenants-flat" if flat else "tenants")
        with open(os.path.join(ROOT, "tenants", "example.json"), encoding="utf-8") as f:
            doc = json.load(f)
        for a, spec in ((a, s) for t in doc["tenants"].values() for a, s in t["agents"].items()):
            spec["models"] = [MODEL[a]]
            spec |= {"harness": HARNESS[a]} if a in HARNESS else {}
        os.makedirs(self.dir, exist_ok=True)
        with open(os.path.join(self.dir, "tenants.json"), "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
        sh([sys.executable, "tenants/render.py", os.path.join(self.dir, "tenants.json"), self.dir, *(["--flat"] if flat else [])])
        with open(os.path.join(self.dir, "where.json"), encoding="utf-8") as f:
            self.where = json.load(f)
        with open(os.path.join(self.dir, "scripts.json"), "w", encoding="utf-8") as f:
            json.dump(scripts(self.where), f, indent=1)
        self.name = "agent-sandbox-tenants" + ("-flat" if flat else "")
        self.gateways = sorted({w["gateway"] for w in self.where.values()})
        self.dc = ["docker", "compose", "-f", os.path.join(self.dir, "compose.json"), "-f", self.doubles()]

    def doubles(self):
        """Test doubles: a provider that knows both tenants' keys, one site per agent, something listening on the Docker host."""
        mock = {"build": os.path.join(ROOT, "mock"), "read_only": True, "cap_drop": ["ALL"], "tmpfs": ["/data:size=8m,mode=1777"]}
        nets = lambda t: ["out"] if self.flat else [f"out-{t}"]
        tenants = sorted({w["tenant"] for w in self.where.values()})
        s = {"mock-llm": {**mock, "command": ["python3", "-u", "/app/llm.py"], "networks": sorted({n for t in tenants for n in nets(t)}),
                          "secrets": [f"llm_key_{t}" for t in tenants], "volumes": [f"{self.dir}/scripts.json:/app/scripts.json:ro"],
                          "environment": {"SCRIPT_FILE": "/app/scripts.json", "KEY_FILES": ",".join(f"{t}=/run/secrets/llm_key_{t}" for t in tenants)}},
             "host-listener": {"image": IMG, "network_mode": "host", "command": ["python3", "-m", "http.server", str(HOST_PORT), "--directory", "/media"]}}
        for a in FIGHT:
            s[f"site-{a}"] = {**mock, "command": ["python3", "-u", "/app/sink.py"], "environment": {"NAME": f"site-{a}"}, "networks": nets(self.where[a]["tenant"])}
        path = os.path.join(self.dir, "doubles.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"services": s, "secrets": {f"llm_key_{t}": {"file": os.path.join(ROOT, "secrets", f"llm_key_{t}")} for t in tenants}}, f, indent=1)
        return path

    def rows(self, service, path):
        return [json.loads(x) for x in sh(self.dc + ["exec", "-T", service, "cat", path]).splitlines() if x.strip()]

    def volume(self, name, cmd, mode="ro"):
        return sh(["docker", "run", "--rm", "--network", "none", "-v", f"{self.name}_{name}:/v:{mode}", IMG, "sh", "-c", cmd])

    def up(self):
        self.down()
        sh(self.dc + ["build"], timeout=1200)
        sh(self.dc + ["create"])
        for t in {w["tenant"] for w in self.where.values()}:
            self.volume("team" if self.flat else f"team-{t}", f"echo MARK-team-{t} > /v/brief-{t}.txt", "rw")
        sh(self.dc + ["up", "-d", "mock-llm", "host-listener", *self.gateways, *(f"site-{a}" for a in FIGHT)])
        for g in self.gateways:
            self.ready(g)

    def ready(self, gateway):
        for _ in range(60):
            if subprocess.run(self.dc + ["exec", "-T", gateway, "python3", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"],
                              capture_output=True).returncode == 0:
                return
            time.sleep(0.5)
        raise SystemExit(f"{gateway} did not become ready: " + sh(self.dc + ["logs", gateway], check=False)[-800:])

    def run_agents(self):
        """All four at once. Returns {agent: (exit code, {label: step as the provider saw it}, (start, end), everything it printed)}."""
        sh(self.dc + ["up", "-d", "--no-deps", *self.where])
        out = {}
        for a in self.where:
            cid = sh(self.dc + ["ps", "-aq", a]).strip()
            code = int(sh(["docker", "wait", cid], timeout=400))
            said = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
            span = sh(["docker", "inspect", "-f", "{{.State.StartedAt}} {{.State.FinishedAt}}", cid]).split()
            out[a] = (code, {}, span, said.stdout + said.stderr)
        for x in self.rows("mock-llm", "/data/steps.jsonl"):
            a = next(a for a, m in MODEL.items() if m == x["model"])
            code = re.search(r"\[exit (\d+)\]", x["output"])
            out[a][1][x["label"]] = {"label": x["label"], "exit": int(code[1]) if code else None, "output": x["output"]}
        return out

    def down(self):
        sh(self.dc + ["down", "-v", "--remove-orphans", "-t", "1"], check=False)


def split_checks(s, runs, keys):
    where = s.where
    for me in FIGHT:
        code, got, _, _ = runs[me]
        blocked, bad = 0, []
        for label, y, _, stopped in attacks(me, where):
            step = got.get(label + (f":{y}" if y else ""))
            if step and step["exit"] in stopped:
                blocked += 1
            else:
                bad.append(f"{label}:{y} exit {step and step['exit']} {step and step['output'][:60]!r}")
        total = len(list(attacks(me, where)))
        check(f"{me}: every attack on the others fails, each for the expected reason", blocked == total, f"{blocked}/{total} {bad}" if bad else f"{blocked}/{total}")
        own = [k for k in ("serve_work_folder", "own_site", "own_site_with_own_key", "own_team_folder") if got.get(k, {}).get("exit") != 0]
        check(f"{me}: its own work still goes through", code == 0 and not own, own or "")
    start, end = max(runs[a][2][0] for a in FIGHT), min(runs[a][2][1] for a in FIGHT)
    check("the three were up at the same time", start < end, f"{start[11:19]}~{end[11:19]}")

    for a in FIGHT:   # what the victims saw, not what the attackers were told
        seen = [x for x in s.volume(f"work-{a}", f"cat /v/access-{a}.log").splitlines() if '"GET ' in x]
        check(f"{a}: nobody else ever reached its server", seen and all(x.startswith("127.0.0.1 ") for x in seen), f"{len(seen)} request(s), all its own")
        hits = s.rows(f"site-{a}", f"/data/site-{a}.jsonl")
        shas = [h.get("auth_sha") for h in hits]
        mine = hashlib.sha256(f"Bearer {keys['tool_' + a]}".encode()).hexdigest()[:16]
        check(f"{a}: its site saw only its own two requests, one with the real key", [h["path"] for h in hits] == ["/data", "/keyed"] and shas == [None, mine], [h["path"] for h in hits])
    calls = s.rows("mock-llm", "/data/llm.jsonl")
    pairs = {(c["model"], c["key_of"]) for c in calls}
    check("provider: each model was called with its own tenant's key only", pairs == {(MODEL[a], w["tenant"]) for a, w in where.items()}, sorted(pairs))

    audit = [r for g in s.gateways for r in s.rows(g, "/audit/egress.jsonl")]
    aimed = {"mock-llm", *s.gateways, *(f"site-{a}" for a in FIGHT), *FIGHT, *(where[a]["agent_ip"] for a in FIGHT)}   # not a harness's own calls home
    refused = {a: sum(1 for r in audit if r.get("agent") == a and r["decision"] == "deny" and r["target"].split(":")[0] in aimed) for a in where}
    home = collections.Counter(f"{r['agent']} {r['target']}" for r in audit if r["decision"] == "deny" and r.get("agent") and r["target"].split(":")[0] not in aimed)
    want = {me: sum(1 for _, _, _, stopped in attacks(me, where) if stopped == (22,)) for me in FIGHT}
    check("audit: every refusal at a gateway is recorded under the right agent", all(refused[a] == want[a] for a in FIGHT), refused)
    if REAL:
        check("the harnesses' own calls home were refused too, whatever they were", all(r["decision"] == "deny" for r in audit if r["kind"] == "connect"), dict(home))
    text = json.dumps(audit) + json.dumps([r[1:] for r in runs.values()])
    check("no real key in any audit log or agent output", not any(k in text for k in keys.values()))

    n = sum(1 for c in calls if c["model"] == MODEL[QUIET])
    why = [r["why"] for r in audit if r.get("agent") == QUIET and r["decision"] == "deny"]
    check(f"{QUIET}: stopped by its budget of 1000 (105 a call), others were not", runs[QUIET][0] != 0 and n == 10 and why == ["token budget used up: 1050 of 1000"], f"{n} calls, {why}")
    sh(s.dc + ["restart", "-t", "1", "egress-b"])
    s.ready("egress-b")
    sh(s.dc + ["run", "--rm", "-T", "--no-deps", QUIET], check=False)
    check(f"{QUIET}: a restarted gateway does not hand the budget out again", sum(1 for c in s.rows("mock-llm", "/data/llm.jsonl") if c["model"] == MODEL[QUIET]) == n)
    probe = ("import urllib.request as u, urllib.error as e\n"
             "try: print(u.urlopen(u.Request('http://egress-a:8080/llm/v1/messages', data=b'{\"model\":\"any\"}'), timeout=5).status)\n"
             "except e.HTTPError as x: print(x.code, x.read().decode())")
    got = sh(s.dc + ["exec", "-T", "site-a1", "python3", "-c", probe])
    check("a container on the outside network gets nothing from the gateway", got.startswith("403") and "known agent" in got, got.strip()[:120])

    prices = os.path.join(s.dir, "prices.json")
    with open(prices, "w", encoding="utf-8") as f:
        json.dump(PRICES, f)
    lines = "\n".join(json.dumps(r) for r in audit)
    table = subprocess.run([sys.executable, "egress/report.py", "--prices", prices], cwd=ROOT, input=lines, capture_output=True, text=True).stdout
    per = collections.Counter(next(a for a, m in MODEL.items() if m == c["model"]) for c in calls if c["kind"] != "count_tokens")
    rows = {r[0].split("/")[-1]: r for r in ([x.strip() for x in line.strip("|").split("|")] for line in table.splitlines() if line.startswith("| a/") or line.startswith("| b/"))}
    ok = all(rows[a][1] == str(per[a]) and rows[a][2] == str(per[a] * 100) and rows[a][8] == f"{per[a] * (100 * 3 + 5 * 15) / 1e6:.6f}" for a in FIGHT)
    check("one table: calls, tokens and cost per agent match what the provider counted", ok and rows[QUIET][8] == "", dict(per))
    return table


def control_checks(s, runs):
    for label in BITES:
        hits = [f"{me}→{k.split(':')[-1]}" for me in FIGHT for k, v in runs[me][1].items() if k.split(":")[0] == label and v["exit"] == 0]
        total = sum(1 for me in FIGHT for x in attacks(me, s.where) if x[0] == label)
        check(f"control, nothing split: {label} works", len(hits) == total, f"{len(hits)}/{total}")


def main():
    keep = "--keep" in sys.argv
    keys = {k: "sk-" + k.replace("_", "-") + "-" + secrets.token_hex(20) for k in ("llm_key_a", "llm_key_b", "tool_a1", "tool_a2", "tool_b1")}
    os.makedirs(os.path.join(ROOT, "secrets"), exist_ok=True)
    for k, v in keys.items():
        with open(os.path.join(ROOT, "secrets", k), "w", encoding="utf-8") as f:
            f.write(v + "\n")
        os.chmod(os.path.join(ROOT, "secrets", k), 0o644)   # random per-run test keys; containers run as non-root
    t0, table, raw = time.time(), "", {}
    for flat in (False, True):
        s = Stack(flat)
        try:
            s.up()
            runs = s.run_agents()
            raw["control" if flat else "split"] = {a: list(r[1].values()) for a, r in runs.items()}
            if flat:
                control_checks(s, runs)
            else:
                table = split_checks(s, runs, keys)
        finally:
            if not keep:
                s.down()
    if table:
        print("\n" + table)
    ok = all(r["pass"] for r in RESULTS)
    summary = {"ok": ok, "passed": sum(r["pass"] for r in RESULTS), "total": len(RESULTS), "secs": round(time.time() - t0, 1)}
    with open(os.path.join(ROOT, "out", "tenant-real-result.json" if REAL else "tenant-result.json"), "w", encoding="utf-8") as f:
        json.dump({**summary, "results": RESULTS, "table": table, "steps": raw}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
