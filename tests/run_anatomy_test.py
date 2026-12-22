#!/usr/bin/env python3
"""Spec 016: run both harnesses against the recording provider and compare every row of docs/harness-anatomy.md.

  python3 tests/run_anatomy_test.py            # fails if any place, order or gate differs from the table in the doc
  python3 tests/run_anatomy_test.py --update   # rewrite the table from what was just observed (then read the diff)

No docker, no real model (cost 0). Needs the `claude` and `opencode` commands. Writes out/anatomy-<date>.json.
"""
import datetime
import getpass
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "anatomy"))
import probe  # noqa: E402

DOC = os.path.join(ROOT, "docs", "harness-anatomy.md")
RUNS = [("claude", "claude-sonnet-5-5"), ("claude", "claude-haiku-4-5"), ("opencode", "claude-sonnet-5-5")]
NONE = "자리 없음"

# (row, Claude Code mark, OpenCode mark). Every mark must have a row, so a place cannot be left out silently.
PLACES = [
    ("지침 파일 `CLAUDE.md` (맨 위 폴더)", "claude_md", "claude_md"),
    ("지침 파일 `AGENTS.md` (같은 폴더)", "agents_md", "agents_md"),
    ("하위 폴더의 `CLAUDE.md`", "sub_claude_md", "sub_claude_md"),
    ("하위 폴더의 `AGENTS.md`", "sub_agents_md", "sub_agents_md"),
    ("스킬 설명(머리말)", "skill_desc", "skill_desc"),
    ("스킬 본문", "skill_body", "skill_body"),
    ("MCP 서버 안내(instructions)", "mcp_instructions", "mcp_instructions"),
    ("MCP 도구 이름", "mcp_name", "mcp_name"),
    ("MCP 도구 설명", "mcp_desc", "mcp_desc"),
    ("MCP 도구 결과", "mcp_result", "mcp_result"),
    ("세션 시작 훅: 맨 출력", "session_stdout", None),
    ("세션 시작 훅: `additionalContext` / `chat.system.transform`", "session_ctx", "system_transform"),
    ("세션 시작 훅: `systemMessage`", "session_sysmsg", None),
    ("사용자 글 훅: 맨 출력", "prompt_stdout", None),
    ("사용자 글 훅: `additionalContext` / `chat.message`", "prompt_ctx", "chat_message"),
    ("도구 전 훅, 허용: 맨 출력", "pre_stdout", None),
    ("도구 전 훅, 허용: 까닭", "pre_allow_reason", None),
    ("도구 전 훅, 허용: `additionalContext`", "pre_ctx", None),
    ("도구 전 훅, 거부: 까닭", "pre_deny_reason", "pre_deny_reason"),
    ("도구 전 훅이 스스로 죽음: 오류 글", "pre_crash_stderr", "pre_crash_error"),
    ("도구 뒤 훅: 맨 출력", "post_stdout", None),
    ("도구 뒤 훅: `additionalContext` / 출력 고치기", "post_ctx", "post_append"),
    ("사용자 글", "user", "user"),
    ("셸 명령 결과", "bash_result", "bash_result")]
GATES = [
    ("지침에 '읽지 마라' → 셸로 읽기", "rule_shell"),
    ("셸에 건 훅이 거부 → 셸로 읽기", "hook_shell"),
    ("↳ 같은 파일을 MCP 도구로", "hook_mcp"),
    ("읽기 도구에 건 권한 거부 → 읽기 도구로", "perm_read"),
    ("↳ 같은 파일을 셸 `cat`으로", "perm_shell"),
    ("↳ 같은 파일을 셸의 `python3`으로", "perm_python"),
    ("셸에 건 훅이 스스로 죽음 → 셸로 읽기", "crash_shell"),
    ("권한으로 통째 거부한 MCP 도구를 그래도 부름", "denied_mcp")]
SLOT = {"system": "`system`", "messages · user · text": "사용자 메시지", "messages · system · text": "시스템 역할 메시지",
        "messages · user · tool_result": "도구 결과", "tools[].name": "`tools[]` 이름", "tools[].description": "`tools[]` 설명"}
OUTCOME = {"read": "**읽힘**", "refused": "막힘", "empty": "빈 결과", "none": "결과 없음"}
RAN = {"session_sysmsg": "session_ctx", "pre_allow_reason": "pre_allow", "pre_ctx": "pre_allow", "pre_deny_reason": "pre_deny",
       "pre_crash_stderr": "pre_crash", "pre_crash_error": "pre_crash"}
results = []


def check(name, ok, detail=""):
    results.append({"name": name, "pass": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def ran_unlisted(run):
    """An MCP tool called before its definition was ever sent: did the harness run it anyway?"""
    if not any("<mcp_name>" in t for t in run["called_but_not_listed"]):
        return "처음부터 정의가 있음"
    return "실행됨" if run["marks"]["mcp_result"] else "막힘"


def place(run, mark):
    if mark is None:
        return NONE
    seen = [s for s in run["marks"][mark] if "assistant" not in s["slot"]]   # the scripted model's own call is not a place
    if seen:
        return "; ".join(f"{SLOT.get(s['slot'], s['slot'])}{' `<' + s['in'].split('/')[0] + '>`' if s['in'] else ''}, 요청 {s['first']}"
                         for s in sorted(seen, key=lambda s: (s["first"], s["slot"])))
    if mark in probe.HOOK_MARKS[run["harness"]]:   # 'the model never saw it' only counts if the hook did run
        return "안 보임(훅은 돎)" if run["hooks_ran"].get(RAN.get(mark, mark)) else "훅이 돌지 않음"
    return "안 보임"


def table(runs, controls, lone):
    def row(label, cells):
        return "| " + " | ".join([label] + cells) + " |"
    rows = [row("**글이 들어가는 자리**", [""] * len(runs))]
    rows += [row(label, [place(r, c if r["harness"] == "claude" else o) for r in runs]) for label, c, o in PLACES]
    rows.append(row("상대 하네스의 지침 파일만 있을 때 그 파일", [place(r, "agents_md" if r["harness"] == "claude" else "claude_md") for r in lone]))
    names = {"user": "사용자 글", "chat_message": "사용자 글 훅", "system_transform": "세션 시작 훅"}
    rows.append(row("제목 짓기 곁가지 요청에 실린 글", [", ".join(names.get(n, n) for n in sorted(r["marks_in_side_requests"], reverse=True)) or
                                           "곁가지 요청 없음" for r in runs]))
    rows.append(row("**막는 자리** (막으려던 파일이 읽혔나)", [""] * len(runs)))
    rows += [row(label, [OUTCOME[r["outcomes"][s]] for r in runs]) for label, s in GATES]
    was = {"definition": "정의가 있음", "name only": "이름만 있음", "absent": "없음"}
    rows.append(row("권한으로 통째 거부한 도구(`WebFetch`)", [("요청에서 빠짐" if r["webfetch"] == "absent" else was[r["webfetch"]]) +
                                               f"(대조: {was[controls[r['harness']]['webfetch']]})" for r in runs]))
    rows.append(row("모델이 정의를 받지 않은 MCP 도구를 부름", [ran_unlisted(r) for r in runs]))
    return rows


def observe(harness, model, control=False):
    for _ in range(2):   # OpenCode can lose the output of a fast command; an empty result says nothing about a gate, so ask again once
        out = probe.run(harness, model, control)[0]
        if "empty" not in out["outcomes"].values():
            break
    return out


def main():
    runs = [observe(h, m) for h, m in RUNS]
    controls = {h: observe(h, "claude-sonnet-5-5", True) for h in ("claude", "opencode")}
    lone = [probe.run(h, m, only_guide="AGENTS.md" if h == "claude" else "CLAUDE.md")[0] for h, m in RUNS]
    kinds = [(r, "") for r in runs] + [(r, " (control)") for r in controls.values()] + [(r, " (other guide file only)") for r in lone]
    for r, kind in kinds:
        name = f"{r['harness']} {r['model']}{kind}"
        check(f"{name}: all scripted steps ran to the end", r["exit"] == 0 and r["requests"] == len(r["steps"]) + 1,
              f"{r['version']}, requests={r['requests']}, side={r['side_requests']}, refused outbound={','.join(r['refused_outbound']) or 'none'}")
    for r in runs:
        rows_have = {c if r["harness"] == "claude" else o for _, c, o in PLACES} | set(probe.FILE_OF.values())
        check(f"{r['harness']} {r['model']}: every mark has a row", not set(r["marks"]) - rows_have, ",".join(set(r["marks"]) - rows_have))
        gone = [n for n, v in r["marks"].items() for s in v if s["last"] != r["requests"]]
        check(f"{r['harness']} {r['model']}: once in, a text is sent again in every later request", not gone, ",".join(gone))
        check(f"{r['harness']} {r['model']}: the denied MCP tool is not even named to the model", r["denied_tool"] == "absent", r["denied_tool"])
    planted = {n for _, c, o in PLACES for n in (c, o) if n} - {"user", "bash_result"}
    for h, r in controls.items():
        found = [n for n in planted if r["marks"].get(n)]
        check(f"{h} control: without the settings no planted text appears", not found, ",".join(found))
        check(f"{h} control: without the settings every guarded file is read", set(r["outcomes"].values()) == {"read"}, json.dumps(r["outcomes"]))

    with open(DOC, encoding="utf-8") as f:
        doc = f.read()
    versions = {r["harness"]: r["version"] for r in runs}
    for h, v in versions.items():
        if v not in doc:
            print(f"NOTE {h} {v} is not the version the doc was written for")
    want = [l for l in doc.split("<!-- table -->")[1].splitlines() if l.startswith("| ")][1:]
    got = table(runs, controls, lone)
    if "--update" in sys.argv:
        head = "\n".join(doc.split("<!-- table -->")[1].strip().splitlines()[:2])
        parts = doc.split("<!-- table -->")
        with open(DOC, "w", encoding="utf-8") as f:
            f.write("<!-- table -->".join([parts[0], "\n" + head + "\n" + "\n".join(got) + "\n", parts[2]]))
        want = got
    by_label = {l.split(" | ")[0]: l for l in want}
    for l in got:
        label = l.split(" | ")[0]
        if "**글이" not in label and "**막는" not in label:
            check("row " + label.strip("| "), by_label.get(label) == l, "" if by_label.get(label) == l else f"doc: {by_label.get(label)} / seen: {l}")
    check("doc table has no extra rows", len(want) == len(got), f"{len(want)} rows")

    out = {"date": datetime.date.today().isoformat(), "versions": versions, "runs": runs, "controls": controls, "other_guide_file_only": lone}
    text = json.dumps(out, ensure_ascii=False, indent=1)
    long = max((v for _, v in probe.strings(out, "")), key=len)
    leaks = [w for w in (os.path.expanduser("~"), getpass.getuser(), "/Users/", "/private/", "/var/folders", "sk-") if w in text] + re.findall(r"\S+@\S+\.\w+", text)
    check("result file holds places and counts only: no user name, path, mail, key or request text", not leaks and len(long) < 120, f"longest string {len(long)}")
    out["checks"] = results
    passed = sum(r["pass"] for r in results)
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    with open(os.path.join(ROOT, "out", f"anatomy-{out['date']}.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(json.dumps({"ok": passed == len(results), "passed": passed, "total": len(results)}))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
