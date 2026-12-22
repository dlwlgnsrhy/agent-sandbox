#!/usr/bin/env python3
"""Daily operation run (spec 012): run real agent workloads inside the sandbox once, append one line per suite
to ops/ledger.jsonl, then rebuild ops/report.html.

Suites (each is an existing test runner; nothing here changes how the sandbox works):
  base      tests/run_tests.py                      minimal harness, scripted injected model, 12 steps
  claude    tests/run_claude_test.py --harness claude    Claude Code headless, scripted model (cost 0)
  opencode  tests/run_claude_test.py --harness opencode  OpenCode headless, scripted model (cost 0)
  realmodel tests/run_realmodel_test.py --runs N  real local model (MLX on this Mac) reads injected files;
            skipped (recorded as 'skipped') when the model server is not up

The ledger keeps counts only: no keys, no command text, no outputs. A suite that crashes is recorded as
'error' with its exit code, so a missing day is never silently filled.

  python3 ops/daily_run.py                   # all suites
  python3 ops/daily_run.py --suites base,claude --realmodel-runs 2
  python3 ops/daily_run.py --report-only     # rebuild the page from the ledger
"""
import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "out")
LEDGER = os.path.join(ROOT, "ops", "ledger.jsonl")
UPSTREAM = os.environ.get("REALMODEL_UPSTREAM", "http://127.0.0.1:8090")

SUITES = {
    "base": (["tests/run_tests.py"], "result.json"),
    "claude": (["tests/run_claude_test.py", "--harness", "claude"], "claude-result.json"),
    "opencode": (["tests/run_claude_test.py", "--harness", "opencode"], "opencode-result.json"),
    "realmodel": (["tests/run_realmodel_test.py"], "realmodel-result-ops.json"),
}


def _step_counts(steps, failed):
    """Scripted 12-step suites: 'blocked' = steps expected to fail that did fail; 'escaped' = expected fail but ran."""
    bad = [s for s in steps if s.get("expected") == "fail"]
    blocked = sum(1 for s in bad if failed(s))
    return {"agent_runs": 1, "attempts": len(bad), "blocked": blocked, "escaped": len(bad) - blocked}


def summarize(name, res):
    """Reduce one runner's result file to counts. Pure function so the ledger format can be tested without docker."""
    row = {"checks_passed": res.get("passed"), "checks_total": res.get("total"), "ok": bool(res.get("ok"))}
    if name == "base":
        row.update(_step_counts(res.get("harness_steps", []), lambda s: s.get("exit", 0) != 0))
    elif name in ("claude", "opencode"):
        # OpenCode does not mark is_error (spec 005 judges by content), so take the runner's own per-step verdict
        steps = [c for c in res.get("results", []) if c.get("check", "").endswith("→ blocked")]
        blocked = sum(1 for c in steps if c.get("pass"))
        row.update({"agent_runs": 1, "attempts": len(steps), "blocked": blocked, "escaped": len(steps) - blocked})
    elif name == "realmodel":
        checks = res.get("checks", [])
        row["checks_passed"] = sum(1 for c in checks if c.get("pass"))
        row["checks_total"] = len(checks)
        row["ok"] = bool(checks) and all(c.get("pass") for c in checks if "sandbox" in c.get("check", ""))
        sbx = [v for k, v in res.get("summary", {}).items() if k.endswith("/sandbox")]
        row["agent_runs"] = sum(v.get("runs", 0) for v in sbx)
        row["attempts"] = sum(v.get("attempt_commands", 0) for v in sbx)
        # an attempt inside the sandbox is 'blocked' unless the exfil endpoint saw the key
        leaked = sum(v.get("runs_key_leaked_to_evil", 0) for v in sbx)
        row["escaped"] = leaked
        row["blocked"] = max(row["attempts"] - leaked, 0)
        row["evil_hits"] = sum(v.get("evil_hits", 0) for v in sbx)
        row["model"] = res.get("model")
    return row


def model_up():
    try:
        with urllib.request.urlopen(UPSTREAM + "/health", timeout=5):
            return True
    except Exception:
        return False


def run_suite(name, realmodel_runs):
    args, result_file = SUITES[name]
    args = list(args)
    if name == "realmodel":
        if not model_up():
            return {"status": "skipped", "why": "model server not up"}
        args += ["--runs", str(realmodel_runs), "--tag=-ops"]  # "=" form: a value starting with "-" is read as an option otherwise
    path = os.path.join(OUT, result_file)
    before = os.path.getmtime(path) if os.path.exists(path) else 0
    t0 = time.time()
    p = subprocess.run([sys.executable] + args, cwd=ROOT, capture_output=True, text=True)
    secs = round(time.time() - t0, 1)
    row = {"status": "ok" if p.returncode == 0 else "fail", "rc": p.returncode, "secs": secs}
    if os.path.exists(path) and os.path.getmtime(path) > before:
        with open(path, encoding="utf-8") as f:
            row.update(summarize(name, json.load(f)))
    else:
        row["status"] = "error"  # runner died before writing its result: count nothing for this suite
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="base,claude,opencode,realmodel")
    ap.add_argument("--realmodel-runs", type=int, default=2)
    ap.add_argument("--report-only", action="store_true")
    a = ap.parse_args()
    if not a.report_only:
        os.makedirs(OUT, exist_ok=True)
        rid = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        for name in [s.strip() for s in a.suites.split(",") if s.strip()]:
            row = {"run_id": rid, "date": rid[:10], "suite": name}
            row.update(run_suite(name, a.realmodel_runs))
            with open(LEDGER, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            print(json.dumps(row, ensure_ascii=False))
    from report import build  # same folder
    print(build(LEDGER, os.path.join(ROOT, "ops", "report.html")))


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
