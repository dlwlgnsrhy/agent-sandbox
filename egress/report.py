#!/usr/bin/env python3
"""One table per caller from the audit log: calls, refusals, tokens, cost, where it was stopped and why.

  docker compose exec -T egress cat /audit/egress.jsonl | python3 egress/report.py [--prices prices.json]

Callers are tenant/agent when the proxy knows them (spec 017), otherwise the address they called from.
prices.json: {"model": {"in": 3.0, "cached": 0.3, "out": 15.0}}, per million tokens. A caller that used a model
without a price gets no cost, not a low one.
"""
import argparse
import collections
import json
import sys


def summarize(lines, prices=None):
    by = collections.OrderedDict()
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict) or "client" not in r:
            continue
        who = f"{r['tenant']}/{r['agent']}" if r.get("agent") else r["client"]
        c = by.setdefault(who, {"llm": 0, "other": 0, "denied": 0, "tokens_in": 0, "tokens_out": 0, "no_count": 0,
                                "models": set(), "why": collections.Counter(), "cost": 0.0})
        if r["decision"] == "deny":
            c["denied"] += 1
            c["why"][f"{r['target']}: {r.get('why', '')}"] += 1
        elif r["decision"] == "allow" and r.get("path", "").endswith("/count_tokens"):   # answers no one and costs nothing
            c["other"] += 1
        elif r["decision"] == "allow":
            c["llm" if r["kind"] == "llm" else "other"] += 1
            if r["kind"] == "llm":
                c["models"].add(r.get("model", "?"))
                c["no_count"] += "tokens_out" not in r
                for k in ("tokens_in", "tokens_out"):
                    c[k] += r.get(k, 0)
                p = (prices or {}).get(r.get("model"))
                if not p or "tokens_out" not in r:
                    c["cost"] = None
                elif c["cost"] is not None:
                    cached = r.get("tokens_cached", 0)
                    c["cost"] += ((r["tokens_in"] - cached) * p["in"] + cached * p.get("cached", p["in"]) + r["tokens_out"] * p["out"]) / 1e6
    return by


def by_work(lines):
    """Who started the work, who did it, what it used (spec 018)."""
    by = collections.OrderedDict()
    for line in lines:
        r = json.loads(line)
        if r.get("kind") == "llm" and r.get("decision") == "allow" and not r.get("path", "").endswith("/count_tokens"):
            c = by.setdefault((r["tenant"], r.get("for", r["agent"]), r["agent"]), [0, 0, 0])
            for i, n in enumerate((1, r.get("tokens_in", 0), r.get("tokens_out", 0))):
                c[i] += n
    return by


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--by-work", action="store_true", help="who started the work, next to who did it")
    ap.add_argument("--prices")
    a = ap.parse_args()
    if a.by_work:
        print("| 시킨 쪽 | 한 쪽 | 모델 호출 | 입력 토큰 | 출력 토큰 |\n|---|---|---|---|---|")
        for (t, starter, who), c in sorted(by_work(x for x in sys.stdin if x.strip()).items()):
            print(f"| {t}/{starter} | {t}/{who} | {c[0]} | {c[1]} | {c[2]} |")
        return
    prices = None
    if a.prices:
        with open(a.prices, encoding="utf-8") as f:
            prices = json.load(f)
    by = summarize(sys.stdin, prices)
    print("| 보낸 쪽 | 모델 호출 | 입력 토큰 | 출력 토큰 | 토큰 수 없는 호출 | 모델 | 다른 통신 | 거부 |" + (" 비용 |" if prices else ""))
    print("|---|---|---|---|---|---|---|---|" + ("---|" if prices else ""))
    for who, c in by.items():
        print(f"| {who} | {c['llm']} | {c['tokens_in']} | {c['tokens_out']} | {c['no_count']} | {', '.join(sorted(c['models'])) or '-'} | {c['other']} | {c['denied']} |"
              + (f" {'' if c['cost'] is None else format(c['cost'], '.6f')} |" if prices else ""))
    for who, c in by.items():
        for why, n in c["why"].most_common():
            print(f"- {who} 거부 {n}번 — {why}")


if __name__ == "__main__":
    main()
