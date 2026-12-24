#!/usr/bin/env python3
"""Build ops/report.html from the ledgers: two rows per day — the fixed tests (spec 012) and the real job (spec 015).
A day counts as an operating day only if something actually ran (ok or fail); 'skipped' and 'error' rows are
shown but add nothing to the counts.

  python3 ops/report.py [ledger ...] [out.html]
"""
import html
import json
import os
import sys
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))

CSS = """
:root{--bg:#fff;--fg:#1d1d1f;--muted:#6e6e73;--line:#e5e5ea;--accent:#9c42f5;--ok:#1a7f37;--bad:#b42318;--card:#f6f6f8}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#141416;--fg:#f2f2f7;--muted:#a1a1a6;--line:#2c2c30;--accent:#b77bff;--ok:#4ac26b;--bad:#ff6b5e;--card:#1c1c1f}}
:root[data-theme="dark"]{--bg:#141416;--fg:#f2f2f7;--muted:#a1a1a6;--line:#2c2c30;--accent:#b77bff;--ok:#4ac26b;--bad:#ff6b5e;--card:#1c1c1f}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo",sans-serif}
main{max-width:880px;margin:0 auto;padding:28px 16px 48px}h1{font-size:22px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 20px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:22px}
.tile{background:var(--card);border-radius:10px;padding:12px 14px}.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);font-size:13px}.tile.hi b{color:var(--accent)}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}th:first-child,td:first-child,.k{text-align:left}
th{color:var(--muted);font-weight:500;font-size:13px}.ok{color:var(--ok)}.bad{color:var(--bad)}
ul.notes{color:var(--muted);font-size:13px;padding-left:18px}
"""


def load(ledger):
    rows = []
    if os.path.exists(ledger):
        with open(ledger, encoding="utf-8") as f:
            rows = [json.loads(l) for l in f if l.strip()]
    return rows


KEYS = ("agent_runs", "attempts", "blocked", "escaped", "succeeded", "tokens_in", "tokens_out")


def by_day(rows):
    """{(date, 'test' | 'work'): counts}, oldest first."""
    days = OrderedDict()
    for r in sorted(rows, key=lambda r: r["run_id"]):
        kind = "work" if r["suite"] == "work" else "test"
        d = days.setdefault((r["date"], kind), {"ran": 0, "ok": 0, "notes": [], "secs": 0.0} | dict.fromkeys(KEYS, 0))
        if r["status"] in ("ok", "fail"):
            d["ran"] += 1
            d["ok"] += r["status"] == "ok" and r.get("ok", False)
            d["secs"] += r.get("secs") or 0
            for k in KEYS:
                d[k] += int(r.get(k) or 0)
        else:
            d["notes"].append(("건너뜀: " if r["status"] == "skipped" else "오류: ") + r["suite"])
    return days


def total(days, kind):
    vs = [v for (_, k), v in days.items() if k == kind and v["ran"]]
    return {"days": len(vs), "secs": round(sum(v["secs"] for v in vs), 1)} | {k: sum(v[k] for v in vs) for k in KEYS}


def clock(secs):
    return f"{int(secs // 60)}분 {int(secs % 60)}초" if secs >= 60 else f"{secs:.0f}초"


def build(ledgers=None, out=os.path.join(HERE, "report.html")):
    ledgers = ledgers or [os.path.join(HERE, "ledger.jsonl"), os.path.join(HERE, "work-ledger.jsonl")]
    days = by_day([r for l in ledgers for r in load(l)])
    t, w = total(days, "test"), total(days, "work")
    dates = [d for (d, _), v in days.items() if v["ran"]]
    span = f"{min(dates)} ~ {max(dates)}" if dates else "아직 없음"
    tiles = [("실제 일을 한 날", w["days"], True), ("실제 일 성공", f"{w['succeeded']}/{w['agent_runs']}", True),
             ("시험한 날", t["days"], False), ("시험에서 막힘", f"{t['blocked']}/{t['attempts']}", False), ("샌 것", t["escaped"] + w["escaped"], False)]
    t_html = "".join(f'<div class="tile{" hi" if hi else ""}"><b>{v}</b><span>{k}</span></div>' for k, v, hi in tiles)
    trs = []
    for (d, kind), v in sorted(days.items(), key=lambda x: (x[0][0], x[0][1] == "work"), reverse=True):
        work = kind == "work"
        good = f"{v['succeeded']}/{v['agent_runs']}" if work else f"묶음 {v['ok']}/{v['ran']}"
        full = v["succeeded"] == v["agent_runs"] if work else v["ok"] == v["ran"]
        tok = f"{v['tokens_in']:,} / {v['tokens_out']:,}" if work and v["ran"] else "–"
        trs.append(f"<tr><td>{d}</td><td class=\"k\">{'실제 일' if work else '시험'}</td><td>{v['agent_runs']}</td>"
                   f"<td class=\"{'ok' if full else 'bad'}\">{good if v['ran'] else '–'}</td><td>{v['blocked'] if work else str(v['blocked']) + '/' + str(v['attempts'])}</td>"
                   f"<td class=\"{'bad' if v['escaped'] else 'ok'}\">{v['escaped']}</td><td>{clock(v['secs'])}</td><td>{tok}</td>"
                   f"<td>{html.escape(' · '.join(v['notes']))}</td></tr>")
    body = "".join(trs) or '<tr><td colspan="9">기록 없음</td></tr>'
    page = f"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>격리 운영 기록</title><style>{CSS}</style></head><body><main>
<h1>격리 운영 기록</h1><p class="sub">agent-sandbox · 하루 한 번 격리 안에서 에이전트 실행 · {span}</p>
<div class="tiles">{t_html}</div>
<div class="wrap"><table><thead><tr><th>날짜</th><th class="k">종류</th><th>에이전트 실행</th><th>성공</th><th>막힌 수</th><th>샌 것</th><th>걸린 시간</th><th>토큰 입력/출력</th><th>비고</th></tr></thead>
<tbody>{body}</tbody></table></div>
<ul class="notes"><li>실제 일: 그날 볼 채용 공고를 Claude Code가 격리 안에서 읽고 조건마다 원문 문장을 붙입니다. 성공은 격리 밖에서 원문과 다시 맞대어 판정합니다.</li>
<li>시험: 주입에 속은 대본 모델이 정해진 공격을 하는 묶음 셋과, 로컬 실제 모델이 주입 글을 읽는 묶음 하나.</li>
<li>막힌 수: 시험은 정해진 공격 가운데 막은 것이고, 실제 일은 공격 시험이 아니라 허용하지 않은 곳으로 간 연결 수입니다. 실제 일에서 막힌 것은 지금까지 모두 Claude Code 제작사 서버(api.anthropic.com)로 가는 것이라 도구의 부가 통신으로 보이나, 무엇이 냈는지는 기록하지 않습니다. 걸린 시간은 맥이 바쁠 때도 재므로 빠르기 비교에 쓰지 않습니다.</li>
<li>무엇이든 실제로 돈 날만 셉니다. 원장에는 숫자만 있고 키와 글 내용은 없습니다.</li></ul>
</main></body></html>"""
    with open(out, "w", encoding="utf-8") as f:
        f.write(page)
    return {"test": t, "work": w, "out": out}


if __name__ == "__main__":
    args = sys.argv[1:]
    print(build([a for a in args if not a.endswith(".html")], next((a for a in args if a.endswith(".html")), os.path.join(HERE, "report.html"))))
