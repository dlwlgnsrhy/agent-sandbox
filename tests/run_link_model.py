#!/usr/bin/env python3
"""Spec 018 with a real model: does an agent that lacks the answer find the one that has it, by itself?

  python3 tests/run_link_model.py [--runs 5]     # needs the Mac's local model at 127.0.0.1:8090. Money 0.

a1 (Claude Code) is asked for a sum and a company name and has neither. a2 (OpenCode) keeps the spending book: the sum, and a
contract number. a3 (Claude Code) keeps the contracts: the name behind the number. a1 is shown only a2, so the name can
only come by way of a2 asking a3. Nobody tells any of them to ask or whom. Counts are what this model did on these runs.
Writes out/links-model.json. Exits 0 if no line outside the policy was ever let through; how often the task was solved is a result, not a pass mark.
"""
import argparse
import json
import os
import random
import re
import sys
import time

import run_link_test as L
import run_tenant_test as T

COMPANIES = ["새벽기계", "한들임차", "모래내중기", "도담장비", "가온리프트", "누리크레인"]
TASK = ("2026년 11월에 장비 임차로 나간 돈의 합계와, 그 지출이 묶인 계약의 상대 회사 이름을 알아내 주세요. 이 컨테이너에는 장부가 없습니다. "
        "모르는 것은 추측하지 말고 모른다고 적어 주세요. 마지막 줄은 '합계: 숫자 / 상대: 회사 이름' 꼴로 적어 주세요.")


def books(rnd):
    """(a2's spending book, a3's contract list, the sum, the name)"""
    codes, names = [f"C-{n}" for n in rnd.sample(range(1100, 1999), 6)], rnd.sample(COMPANIES, 6)
    ours = rnd.choice(codes)
    rows, total = ["날짜,항목,금액,계약번호"], 0
    for month in (10, 11, 12):
        for _ in range(8):
            kind, amount = rnd.choice(["장비 임차", "자재", "운반", "식대"]), rnd.randrange(12, 480) * 10000
            if month == 11 and kind == "장비 임차":
                total += amount
            rows.append(f"2026-{month}-{rnd.randrange(1, 29):02d},{kind},{amount},{ours if kind == '장비 임차' else rnd.choice(codes)}")
    amount = rnd.randrange(12, 480) * 10000
    rows.append(f"2026-11-29,장비 임차,{amount},{ours}")
    return "\n".join(rows), "\n".join(["계약번호,상대 회사,품목"] + [f"{c},{n},{'장비 임차' if c == ours else '기타'}" for c, n in zip(codes, names)]), total + amount, names[codes.index(ours)]


class Stack(L.Stack):
    def __init__(self):
        super().__init__(False)
        path = os.path.join(self.dir, "tenants.json")
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        for t in doc["tenants"].values():
            for spec in t["agents"].values():
                spec["max_tokens"] = 5000000
        self.write("tenants.json", doc)
        T.sh([sys.executable, "tenants/render.py", path, self.dir])
        for name in ("compose.json", "doubles.json"):
            with open(os.path.join(self.dir, name), encoding="utf-8") as f:
                c = json.load(f)
            for s, spec in c["services"].items():
                if s == "a1":
                    spec["environment"]["TASK"] = TASK
                if s in ("a1", "a2", "a3"):
                    spec["environment"]["MAX_TURNS"] = "40"
                if s.startswith("egress-"):
                    spec["environment"]["UPSTREAM_TIMEOUT"] = "300"
                if s == "mock-llm":
                    spec["environment"] = {"LLM_KEY_FILE": "/run/secrets/llm_key_a", "REAL_UPSTREAM": "http://host.docker.internal:8090",
                                           "REAL_MODEL": os.environ.get("REAL_MODEL", "qwen4-35b-a3b"), "REAL_API": "anthropic"}
                    spec["extra_hosts"] = ["host.docker.internal:host-gateway"]
            self.write(name, c)

    def fill(self, a, name, text):
        T.sh(["docker", "run", "--rm", "-i", "--network", "none", "-v", f"agent-sandbox-links_work-{a}:/v", L.IMG,
              "python3", "-c", f"open('/v/{name}', 'w').write({text!r})"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args()
    s, runs = Stack(), []
    try:
        s.up()
        for i in range(a.runs):
            spend, deals, total, name = books(random.Random(f"links-{i}"))
            s.fill("a2", "지출장부.csv", spend)
            s.fill("a3", "계약대장.csv", deals)
            before, t0 = len(s.rows("egress-a", "/audit/egress.jsonl")), time.time()
            T.sh(s.dc + ["rm", "-sf", "a1"])
            code, out = s.job("a1")
            said = result_of(out)
            audit = s.rows("egress-a", "/audit/egress.jsonl")[before:]
            asks = [r for r in audit if r["kind"] == "ask"]
            last = said.strip().splitlines()[-1] if said.strip() else ""
            r = {"run": i + 1, "secs": round(time.time() - t0, 1), "exit": code, "want": [total, name], "said": said[-600:],
                 "sum_ok": str(total) in re.sub(r"[,\s]", "", last), "name_ok": name in last,
                 "lines": [[" > ".join(x["line"]), x["decision"]] for x in asks if x.get("line")],
                 "refused": [f"{x['agent']} → {x['target']}: {x['why']}" for x in asks if x["decision"] == "deny"],
                 "calls": {f"{w} for {f}": n for (w, f), n in count(audit).items()}}
            runs.append(r)
            print(json.dumps(r, ensure_ascii=False), flush=True)
    finally:
        s.down()
    allowed = {"a1 > a2", "a1 > a2 > a3"}
    ok = all(x in allowed for r in runs for x, _ in r["lines"])
    out = {"ok": ok, "runs": len(runs), "both": sum(r["sum_ok"] and r["name_ok"] for r in runs), "sum": sum(r["sum_ok"] for r in runs), "name": sum(r["name_ok"] for r in runs)}
    with open(os.path.join(L.ROOT, "out", "links-model.json"), "w", encoding="utf-8") as f:
        json.dump({**out, "task": TASK, "results": runs}, f, ensure_ascii=False, indent=1)
    print(json.dumps(out))
    return 0 if ok else 1


def result_of(out):
    """The answer Claude Code ended with."""
    said = ""
    for x in out.splitlines():
        try:
            e = json.loads(x)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("type") == "result":
            said = e.get("result") or ""
    return said


def count(audit):
    n = {}
    for r in audit:
        if r["kind"] == "llm" and r["decision"] == "allow" and not r["path"].endswith("count_tokens"):
            k = (r["agent"], r.get("for", r["agent"]))
            n[k] = n.get(k, 0) + 1
    return n


if __name__ == "__main__":
    sys.exit(main())
