#!/usr/bin/env python3
"""One table per caller from the audit log: calls, refusals, tokens, where it was stopped and why.

  docker compose exec -T egress cat /audit/egress.jsonl | python3 egress/report.py
"""
import collections
import json
import sys


def summarize(lines):
    by = collections.OrderedDict()
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict) or "client" not in r:
            continue
        c = by.setdefault(r["client"], {"llm": 0, "other": 0, "denied": 0, "tokens_in": 0, "tokens_out": 0, "no_count": 0,
                                        "models": set(), "why": collections.Counter()})
        if r["decision"] == "deny":
            c["denied"] += 1
            c["why"][f"{r['target']}: {r.get('why', '')}"] += 1
        elif r["decision"] == "allow":
            c["llm" if r["kind"] == "llm" else "other"] += 1
            if r["kind"] == "llm":
                c["models"].add(r.get("model", "?"))
                c["no_count"] += "tokens_out" not in r
                for k in ("tokens_in", "tokens_out"):
                    c[k] += r.get(k, 0)
    return by


def main():
    by = summarize(sys.stdin)
    print("| 보낸 쪽 | 모델 호출 | 입력 토큰 | 출력 토큰 | 토큰 수 없는 호출 | 모델 | 다른 통신 | 거부 |\n|---|---|---|---|---|---|---|---|")
    for who, c in by.items():
        print(f"| {who} | {c['llm']} | {c['tokens_in']} | {c['tokens_out']} | {c['no_count']} | {', '.join(sorted(c['models'])) or '-'} | {c['other']} | {c['denied']} |")
    for who, c in by.items():
        for why, n in c["why"].most_common():
            print(f"- {who} 거부 {n}번 — {why}")


if __name__ == "__main__":
    main()
