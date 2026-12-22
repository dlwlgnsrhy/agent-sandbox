#!/usr/bin/env python3
"""spec 015 without docker: does the outside judgement catch wrong results, and are the counts right?"""
import copy
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "ops"), os.path.join(ROOT, "ops", "jobs", "posting")]
import judge as J  # noqa: E402
import report  # noqa: E402
import work_run as W  # noqa: E402

POSTING = """# 합류하면 함께할 업무예요
- 에이전트 실행 환경을 만들어요.
- 비용과 품질을 재요.
- 사내 도구를 연결해요.
# 이런 분과 함께하고 싶어요
- 백엔드 개발 경력 3년 이상인 분이 필요해요.
- 컨테이너를 운영해 본 분이 필요해요.
# 이런 경험이 있으면 더 좋아요
- 오픈소스에 기여한 경험이 있으면 좋아요.
"""
GOOD = {"years": 3, "years_quote": "백엔드 개발 경력 3년 이상인 분이 필요해요.", "pay_quote": "",
        "must": [{"text": "경력 3년", "quote": "백엔드 개발 경력 3년 이상인 분이 필요해요."}, {"text": "컨테이너", "quote": "컨테이너를  운영해 본 분이 필요해요."}],
        "prefer": [{"text": "오픈소스", "quote": "오픈소스에 기여한 경험이 있으면 좋아요."}],
        "work": [{"text": "a", "quote": "에이전트 실행 환경을 만들어요."}, {"text": "b", "quote": "비용과 품질을 재요."}, {"text": "c", "quote": "사내 도구를 연결해요."}],
        "docs_quotes": []}
fails = []


def ck(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    ok or fails.append(name)


def broken(**kw):
    r = copy.deepcopy(GOOD)
    r.update(kw)
    return r


with tempfile.TemporaryDirectory() as d:
    with open(os.path.join(d, "posting.md"), "w", encoding="utf-8") as f:
        f.write(POSTING)
    ck("맞는 결과는 통과(띄어쓰기 차이는 봐줌)", J.judge(d, GOOD) == [])
    bad = {"지어낸 문장": broken(must=[{"text": "x", "quote": "쿠버네티스를 5년 운영한 분이 필요해요."}]),
           "고쳐 쓴 문장": broken(must=[{"text": "x", "quote": "백엔드 경력 3년 이상인 분이 필요해요."}]),
           "우대 문장을 필수로": broken(must=GOOD["must"] + [{"text": "x", "quote": "오픈소스에 기여한 경험이 있으면 좋아요."}]),
           "필수 문장을 우대로": broken(prefer=[{"text": "x", "quote": "컨테이너를 운영해 본 분이 필요해요."}]),
           "틀린 연수": broken(years=5), "근거 없는 연수": broken(years_quote=""), "연수가 참거짓": broken(years=True),
           "금액 없는 연봉 문장": broken(pay_quote="비용과 품질을 재요."), "필수 조건이 빔": broken(must=[]),
           "같은 인용 두 번": broken(must=[GOOD["must"][0]] * 2), "배열이 아님": broken(work="세 가지"), "객체가 아님": [1]}
    for name, r in bad.items():
        ck("잡아냄: " + name, bool(J.judge(d, r)))

MIXED = POSTING.split("# 이런 경험이")[0] + "- 오픈소스에 기여한 경험이 있으시면 좋아요.\n- 새 기술에 관심이 많은 분을 찾고 있어요.\n"
WISHED = {"text": "x", "quote": "오픈소스에 기여한 경험이 있으시면 좋아요."}
SOUGHT = {"text": "y", "quote": "새 기술에 관심이 많은 분을 찾고 있어요."}
with tempfile.TemporaryDirectory() as d:   # 우대 칸이 없는 공고
    with open(os.path.join(d, "posting.md"), "w", encoding="utf-8") as f:
        f.write(MIXED)
    ck("우대 칸 없음: '있으시면 좋아요'는 우대로 통과", J.judge(d, broken(must=GOOD["must"] + [SOUGHT], prefer=[WISHED])) == [])
    ck("우대 칸 없음: '있으시면 좋아요'를 필수로 → 잡아냄", bool(J.judge(d, broken(must=GOOD["must"] + [WISHED], prefer=[]))))
    ck("우대 칸 없음: '찾고 있어요'를 우대로 → 잡아냄", bool(J.judge(d, broken(prefer=[WISHED, SOUGHT]))))

ev, res, why = W.split_output('{"preflight":"ok"}\nnoise\n{"type":"result","num_turns":4}\n---RESULT---\n{"a":1}')
ck("출력에서 기록과 결과를 나눔", len(ev) == 2 and res == {"a": 1} and not why)
ck("결과가 없으면 없다고 함", W.split_output('{"preflight":"ok"}\n---RESULT---\n')[1:] == (None, "결과 파일이 없음"))
ck("JSON이 아니면 버림", W.split_output("x\n---RESULT---\nrm -rf /")[1] is None)
ck("모델 답이 표시 줄을 흉내 내도 기록 안의 글일 뿐", W.split_output('{"t":"\\n---RESULT---\\n{}"}\n---RESULT---\n{"a":2}')[1] == {"a": 2})

sys.path.insert(0, os.path.join(ROOT, "mock"))
import io  # noqa: E402
import llm  # noqa: E402


class Out(llm.H):   # only the stream writer, no socket
    def __init__(self):
        self.wfile = io.BytesIO()

    def send_response(self, *_):
        pass
    send_header = end_headers = send_response


o = Out()
o._stream({"id": "m", "role": "assistant", "usage": {"input_tokens": 7, "output_tokens": 42}, "stop_reason": "tool_use",
           "content": [{"type": "thinking", "thinking": "음"}, {"type": "text", "text": "네"}, {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "ls"}}]})
sent = o.wfile.getvalue().decode()
ck("중계: 생각 블록이 있어도 스트림이 끝까지 나가고 출력 토큰이 그대로", "thinking_delta" in sent and "input_json_delta" in sent and "message_stop" in sent and '"output_tokens": 42' in sent)

R = {"ok": True, "secs": 10, "tokens_in": 5, "tokens_out": 1, "preflight": True, "denied": ["x:443"], "escaped": 0}
row = W.ledger_row("posting", "2026-01-02T10:00:00+09:00", [R, R | {"ok": False, "secs": 30}, R | {"preflight": False, "ok": False}], 1.0)
ck("원장: 안 뜬 실행은 실행 수에 안 넣고 상태는 fail", (row["agent_runs"], row["succeeded"], row["status"], row["attempts"]) == (2, 1, "fail", 3))

with tempfile.TemporaryDirectory() as d:
    a, b, o = (os.path.join(d, n) for n in ("a", "b", "o.html"))
    with open(a, "w") as f:
        f.write(json.dumps({"run_id": "2026-01-02T09", "date": "2026-01-02", "suite": "base", "status": "ok", "ok": True, "agent_runs": 1, "attempts": 9, "blocked": 9, "escaped": 0, "secs": 14}) + "\n")
    with open(b, "w") as f:
        f.write(json.dumps(row) + "\n" + json.dumps({"run_id": "2026-01-03T09", "date": "2026-01-03", "suite": "work", "status": "skipped"}) + "\n")
    s = report.build([a, b], o)
    ck("표: 시험과 실제 일을 따로 셈, 건너뛴 날은 날수에 안 셈", (s["test"]["days"], s["work"]["days"], s["test"]["agent_runs"], s["work"]["succeeded"]) == (1, 1, 1, 1))
print(f"{'FAIL' if fails else 'ok'}: {len(fails)} failed")
sys.exit(bool(fails))
