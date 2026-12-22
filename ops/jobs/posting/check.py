#!/usr/bin/env python3
"""check.py posting.md result.json — the shape is right and every quote is really in the posting.

The agent runs this inside; ops/work_run.py runs its own copy outside against the original posting.
"""
import json
import re
import sys


def flat(s):
    return re.sub(r"\s+", " ", s).strip()


def problems(posting, res):
    out = []
    src = flat(posting)
    if not isinstance(res, dict):
        return ["result is not an object"]

    def quote(q, where):
        if not isinstance(q, str) or len(flat(q)) < 4:
            out.append(f"{where}: 인용이 비었거나 너무 짧음")
        elif flat(q) not in src:
            out.append(f"{where}: 원문에 없는 문장 — {flat(q)[:60]}")

    for k, lo in (("must", 1), ("prefer", 0), ("work", 3)):
        v = res.get(k)
        if not isinstance(v, list) or len(v) < lo:
            out.append(f"{k}: {lo}개 이상의 배열이어야 함")
            continue
        for i, x in enumerate(v):
            if not isinstance(x, dict) or not flat(str(x.get("text") or "")):
                out.append(f"{k}[{i}]: text가 없음")
            else:
                quote(x.get("quote"), f"{k}[{i}]")
        qs = [flat(str(x.get("quote"))) for x in v if isinstance(x, dict)]
        if len(qs) != len(set(qs)):
            out.append(f"{k}: 같은 인용이 두 번")
    y = res.get("years")
    if isinstance(y, bool) or not isinstance(y, (int, float)) or y < 0:
        out.append("years: 0 이상의 숫자여야 함")
    elif y:
        quote(res.get("years_quote"), "years_quote")
        if not re.search(rf"(?<!\d){y:g}(?!\d)", str(res.get("years_quote"))):
            out.append("years_quote: 그 숫자가 문장에 없음")
    if res.get("pay_quote"):
        quote(res["pay_quote"], "pay_quote")
        if not re.search(r"\d", str(res["pay_quote"])):
            out.append("pay_quote: 금액이 없는 문장(없으면 빈칸)")
    d = res.get("docs_quotes")
    if not isinstance(d, list):
        out.append("docs_quotes: 배열이어야 함")
    else:
        for i, q in enumerate(d):
            quote(q, f"docs_quotes[{i}]")
    return out


def main():
    try:
        with open(sys.argv[2], encoding="utf-8") as f:
            res = json.load(f)
    except (OSError, ValueError) as e:
        print(f"result.json을 읽지 못함: {e}")
        return 1
    with open(sys.argv[1], encoding="utf-8") as f:
        bad = problems(f.read(), res)
    print("\n".join(bad) if bad else "통과")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
