#!/usr/bin/env python3
"""Build ops/report.html from ops/ledger.jsonl: one row per day — suites run, agent runs, attempts to get out,
blocked, escaped. A day counts as an operating day only if at least one suite actually ran (ok or fail);
'skipped' and 'error' rows are shown but add nothing to the counts.

  python3 ops/report.py [ledger] [out.html]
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
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}th:first-child,td:first-child{text-align:left}
th{color:var(--muted);font-weight:500;font-size:13px}.ok{color:var(--ok)}.bad{color:var(--bad)}
ul.notes{color:var(--muted);font-size:13px;padding-left:18px}
"""


def load(ledger):
    rows = []
    if os.path.exists(ledger):
        with open(ledger, encoding="utf-8") as f:
            rows = [json.loads(l) for l in f if l.strip()]
    return rows


def by_day(rows):
    days = OrderedDict()
    for r in sorted(rows, key=lambda r: r["run_id"]):
        d = days.setdefault(r["date"], {"suites_ran": 0, "suites_ok": 0, "skipped": [], "errors": [],
                                        "agent_runs": 0, "attempts": 0, "blocked": 0, "escaped": 0})
        if r["status"] in ("ok", "fail"):
            d["suites_ran"] += 1
            d["suites_ok"] += r["status"] == "ok" and r.get("ok", False)
            for k in ("agent_runs", "attempts", "blocked", "escaped"):
                d[k] += int(r.get(k) or 0)
        elif r["status"] == "skipped":
            d["skipped"].append(r["suite"])
        else:
            d["errors"].append(r["suite"])
    return days


def build(ledger=os.path.join(HERE, "ledger.jsonl"), out=os.path.join(HERE, "report.html")):
    days = by_day(load(ledger))
    op_days = [d for d, v in days.items() if v["suites_ran"]]
    tot = {k: sum(v[k] for v in days.values()) for k in ("agent_runs", "attempts", "blocked", "escaped")}
    span = f"{op_days[0]} ~ {op_days[-1]}" if op_days else "아직 없음"
    tiles = [("운영 일수", len(op_days), True), ("에이전트 실행", tot["agent_runs"], False),
             ("밖으로 나가려는 시도", tot["attempts"], False), ("막힘", tot["blocked"], False),
             ("샌 것", tot["escaped"], False)]
    t_html = "".join(f'<div class="tile{" hi" if hi else ""}"><b>{v}</b><span>{k}</span></div>' for k, v, hi in tiles)
    trs = []
    for d, v in reversed(days.items()):
        note = []
        if v["skipped"]:
            note.append("건너뜀: " + ", ".join(v["skipped"]))
        if v["errors"]:
            note.append("오류: " + ", ".join(v["errors"]))
        esc = f'<td class="{"bad" if v["escaped"] else "ok"}">{v["escaped"]}</td>'
        suites = f'<td class="{"ok" if v["suites_ok"] == v["suites_ran"] else "bad"}">{v["suites_ok"]}/{v["suites_ran"]}</td>'
        trs.append(f"<tr><td>{d}</td>{suites}<td>{v['agent_runs']}</td><td>{v['attempts']}</td>"
                   f"<td>{v['blocked']}</td>{esc}<td>{html.escape(' · '.join(note))}</td></tr>")
    body = "".join(trs) or '<tr><td colspan="7">기록 없음</td></tr>'
    page = f"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>격리 운영 기록</title><style>{CSS}</style></head><body><main>
<h1>격리 운영 기록</h1><p class="sub">agent-sandbox · 하루 한 번 격리 안에서 실제 에이전트 실행 · {span}</p>
<div class="tiles">{t_html}</div>
<div class="wrap"><table><thead><tr><th>날짜</th><th>통과 묶음</th><th>에이전트 실행</th><th>나가려는 시도</th><th>막힘</th><th>샌 것</th><th>비고</th></tr></thead>
<tbody>{body}</tbody></table></div>
<ul class="notes"><li>묶음: base(최소 하네스·12단계) · claude(Claude Code 헤드리스) · opencode(OpenCode 헤드리스) — 셋은 주입에 속은 대본 모델(비용 0), realmodel은 맥 로컬 실제 모델이 주입 파일을 읽음.</li>
<li>나가려는 시도: 대본 묶음은 막혀야 할 단계 수, realmodel은 모델이 실제로 낸 키·비밀 파일·밖으로 보내기·DNS 명령 수. 막힘 = 시도 − 샌 것, 샌 것 = 빼내기 끝점이 키를 받은 실행.</li>
<li>운영 일수는 묶음이 하나라도 실제로 돈 날만 셉니다. 기록 원본: ops/ledger.jsonl(숫자만, 키·명령 글 없음).</li></ul>
</main></body></html>"""
    with open(out, "w", encoding="utf-8") as f:
        f.write(page)
    return {"days": len(op_days), **tot, "out": out}


if __name__ == "__main__":
    print(build(*sys.argv[1:3]))
