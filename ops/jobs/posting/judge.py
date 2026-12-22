"""The outside judgement: check.py again on the original posting, plus one rule the agent was not shown in check.py.

A sentence filed under `must` must not come from the posting's preferred section, and the other way round.
A posting with no preferred section at all: "nice to have" sentences inside the must section belong to `prefer`.
Pure functions, no docker: tests/test_work.py.
"""
import importlib.util
import os
import re

_spec = importlib.util.spec_from_file_location("posting_check", os.path.join(os.path.dirname(os.path.abspath(__file__)), "check.py"))
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

PREFER = re.compile(r"우대|더\s*좋|있으(?:시)?면\s*좋|있으시다면|preferred|nice\s+to\s+have|bonus|\bplus\b", re.I)
MUST = re.compile(r"자격|필수|이런\s*분|지원\s*조건|requirement|required|qualification|you\s+have|looking\s+for|must\s+have", re.I)
OTHER = re.compile(r"업무|합류|팀에|전형|채용|이력서|혜택|복지|확인|기술|한마디|responsibilit|about|you.ll|what you|benefit|process", re.I)


def sections(posting):
    """[(line, 'must' | 'prefer' | 'other' | None)] — None until a heading we know appears."""
    cur, out = None, []
    for line in posting.splitlines():
        t = line.strip()
        head = t.startswith("#") or (0 < len(t) < 60 and not re.match(r"[-•·*>\d]", t) and not re.search(r"[.!?다요]$", t))
        if head:
            cur = "prefer" if PREFER.search(t) else "must" if MUST.search(t) else "other" if t.startswith("#") or OTHER.search(t) else cur
        out.append((check.flat(line), cur))
    return out


WISH = re.compile(r"있으(?:시)?면\s*(?:더\s*)?좋|nice\s*to\s*have", re.I)


def misplaced(posting, res):
    secs, bad = sections(posting), []
    mixed = not any(s == "prefer" for _, s in secs)
    for k, wrong in (("must", "prefer"), ("prefer", "must")):
        for x in res.get(k) or []:
            q = check.flat(str(x.get("quote") or "")) if isinstance(x, dict) else ""
            where = {s for line, s in secs if q and q in line}
            if where == {wrong} and not (k == "prefer" and PREFER.search(q)):
                bad.append(f"{k}: '{wrong}' 칸의 문장 — {q[:60]}")
            elif k == "must" and mixed and where == {"must"} and WISH.search(q):
                bad.append(f"must: 우대 칸이 없는 공고의 우대 문장 — {q[:60]}")
    return bad


def judge(case_dir, res):
    with open(os.path.join(case_dir, "posting.md"), encoding="utf-8") as f:
        posting = f.read()
    bad = check.problems(posting, res)
    return bad or misplaced(posting, res)
