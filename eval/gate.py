#!/usr/bin/env python3
"""spec 014: judge a coding harness from the outside. The gate sees only the task text and the work folder.

(1) precheck(task, work)  before the run: a file the task tells us to read or change is missing -> stop with a reason.
                          Files the task asks to create, or allows to be absent, never stop the run;
                          a name with no clue around it does not either.
(2) postcheck(...)        after the run: code changed -> run the tests here, on a copy, and put the result in the verdict.

python3 eval/gate.py --task task.md --work DIR     exit 0 = go, 3 = stop
python3 eval/gate.py --selftest                    rules and test-run logic on small cases
python3 eval/gate.py --phrases eval/gate_phrases.json   false-stop / miss counts on the separate phrase set
Rules read Korean particles and verbs; other languages are out of scope.
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile

EXT = ("csv|tsv|json|jsonl|ya?ml|toml|ini|cfg|conf|env|txt|md|rst|log|xml|html?|css|sql|db|sqlite|xlsx?|docx?|pptx?|pdf|"
       "py|js|jsx|mjs|ts|tsx|sh|go|rs|java|kt|rb|php|c|cc|cpp|h|hpp|png|jpe?g|svg|zip|parquet|ipynb|lock|proto|tf")
FILE = re.compile(r"(?<![\w*./-])((?:\.{0,2}/)?(?:[\w.-]+/)*[\w-][\w.-]*\.(?:%s))(?![A-Za-z0-9_*]|\.[A-Za-z0-9])" % EXT)
PRODUCT = {"node.js", "vue.js", "next.js", "react.js", "express.js", "three.js", "d3.js", "nuxt.js"}  # names, not files
CODE = (".py", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".sh", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".c", ".cc", ".cpp", ".h", ".hpp")

# What the first verb after a name says about it. The same verb can mean the opposite after another particle:
# "a.csv를 변환" needs a.csv, "a.csv로 변환" makes it. So each particle has its own list.
OBJ_MAKE = r"(?:새로|만들|만든|만드|생성|작성|그려|그리|써 ?줘|쓰세|쓰고|짜|남기|남겨)"
OBJ_READ = (r"(?:읽|열어|열고|보고|봐|참고|참조|불러|고쳐|고치|고친|수정|바꾸|바꿔|변경|변환|분석|세어|세서|합계|찾|확인|검토|파싱|기준|기반|바탕|비교|합쳐|"
            r"지우|지워|삭제|제거|실행|돌려|돌리|옮기|정렬|정리|업데이트|추가|리팩|최적화|풀어|뽑|추출|정제|나눠|분리|통일)")
INTO_EDIT = r"(?:추가|고쳐|고치|수정|바꾸|바꿔|변경|반영|삭제|제거|지워|붙여)"         # "a.py에 시험을 추가": a.py is there already
INTO_MAKE = r"(?:만들|생성|저장|기록|적어|적으|적고|써|쓰고|쓰세|쓰라|쓴다|남기|남겨|출력|정리|담아|담으|모아|넣)"
BY_USE = r"^\s*(?:실행|검증|확인|통과|돌려|돌리|테스트|시험|점검|비교)"               # "check.py로 검증": check.py is there already
HERE = r"^\s*(?:에서|의|안의?|속의?|내의?|에 ?(?:있|들어 ?있|들어간|적힌|정의|나온|저장된|기록된|담긴)|(?:이|가) ?(?:실패|깨|틀|안 ))"
JOIN = r"^\s*(?:와|과|랑|이랑|하고|및|그리고|,|·|/)\s*(?:그리고\s*)?$"
OPTIONAL = r"^[`'\"]?\s*(?:파일)?\s*(?:이|가|은|는)?\s*(?:아직\s*)?(?:없으면|없다면|없을 ?때|없는 ?경우|있으면|있다면|있을 ?때)"
NOUN = r"^\s*(?:(?:이라는|라는)\s*)?(?:새\s*)?(?:파일|이름|문서|스크립트|표)?\s*"


def mentions(text):
    """[(name, kind)] in order; kind: input | output | optional | command | unclear."""
    found = [m for m in FILE.finditer(text) if m.group(1).lower() not in PRODUCT]
    out = []
    for i, m in enumerate(found):
        rest = text[m.end():]
        stop = re.search(r"(?<=[가-힣])[.!?](?:\s|$)|\n", rest)  # sentence end
        rest = rest[:stop.start()] if stop else rest
        nxt = found[i + 1].start() - m.end() if i + 1 < len(found) else len(rest)
        own = re.sub(r"^[`'\"”’)]+", "", rest[:nxt])   # words between this name and the next one
        own = re.sub(r"^\([^)]*\)", "", own)
        before = text[:m.start()]
        into, by = re.match(NOUN + r"(?:에다가?|에)(?![가-힣])", own), re.match(NOUN + r"(?:으로|로)(?![가-힣])", own)
        if re.search(OPTIONAL, own):
            k = "optional"
        elif re.search(JOIN, own) and i + 1 < len(found):
            k = "join"
        elif in_command(text, m.start()):
            k = "command"
        elif re.search(r"(?:새 ?파일|새로운 ?파일|새로|신규)(?:인|로)?\s*[`'\"“‘(]*$", before):
            k = "output"
        elif re.search(r"(?:기존|원본|현재)\s*[`'\"“‘(]*$", before) or re.search(HERE, own):
            k = "input"
        elif by:    # "...로": a destination, unless it is the tool being used
            k = "input" if re.search(BY_USE, own[by.end():]) else "output"
        elif into:  # "...에": an existing file being edited, or a place to write the answer
            k = first(own, INTO_MAKE, INTO_EDIT)
        else:       # object / topic particle or none
            k = first(own, OBJ_MAKE, OBJ_READ)
        name = m.group(1)
        glued = re.match(r"[가-힣]+(?=[A-Za-z_])", name)  # "스키마validate.py" typed without a space
        out.append([name[glued.end():] if glued else name, k])
    for i in range(len(out) - 2, -1, -1):  # "a.py and b.py" share the role of the last one
        if out[i][1] == "join":
            out[i][1] = out[i + 1][1]
    return [(n, "unclear" if k == "join" else k) for n, k in out]


def first(own, make, read):
    mk, rd = re.search(make, own), re.search(read, own)
    if mk and (not rd or mk.start() < rd.start()):
        return "output"
    return "input" if rd else "unclear"


def in_command(text, pos):
    """Inside `...` that starts like a command line."""
    if text.count("`", 0, pos) % 2 == 0:
        return False
    start = text.rfind("`", 0, pos) + 1
    return bool(re.match(r"\s*(?:\$ )?(?:python3?|pytest|node|npm|npx|bash|sh|make|go|cargo|cat|psql|sqlite3|docker|curl)\s", text[start:pos + 1]))


def walk(work):
    for d, ds, fs in os.walk(work):
        ds[:] = [x for x in ds if x not in (".git", "__pycache__", "node_modules", ".pytest_cache")]
        for f in fs:
            yield os.path.relpath(os.path.join(d, f), work)


def precheck(task, work):
    have = set(walk(work))
    names = {os.path.basename(p) for p in have}
    roles = {}
    for n, k in mentions(task):
        roles.setdefault(os.path.normpath(n), []).append(k)
    missing = []
    for n, ks in roles.items():
        if n in have or os.path.basename(n) in names:  # "data 폴더의 orders.json" names it without the folder
            continue
        if "output" in ks or "optional" in ks or not {"input", "command"} & set(ks):
            continue  # made by this task, allowed to be absent, or no clue at all: a wrong stop costs more than a warning
        missing.append(n)
    if not missing:
        return {"go": True, "missing": [], "reason": ""}
    near = sorted(p for p in have if os.path.splitext(p)[1] in {os.path.splitext(m)[1] for m in missing})[:5]
    why = "과제가 말한 입력 파일이 없습니다: %s." % ", ".join(missing)
    if near:
        why += " 비슷한 파일은 있지만(%s) 대신 쓰지 않습니다. 어느 파일인지 알려 주세요." % ", ".join(near)
    return {"go": False, "missing": missing, "reason": why}


def snapshot(work):
    s = {}
    for p in walk(work):
        try:
            s[p] = hashlib.sha256(open(os.path.join(work, p), "rb").read()).hexdigest()
        except OSError:
            pass
    return s


def changed_code(before, after):
    return sorted(p for p in set(before) | set(after) if p.endswith(CODE) and before.get(p) != after.get(p))


def named_commands(task):
    """Run commands the task itself quotes: these must pass at the end."""
    out = []
    for c in re.findall(r"`([^`\n]+)`", task):
        if re.match(r"(?:python3?|pytest|node|npm (?:run )?test|make test|go test|cargo test|bash|sh)\b(?:\s|$)", c.strip()) and c.strip() not in out:
            out.append(c.strip())
    return out


def found_tests(work):
    """Test files in the folder that can be run on their own."""
    return ["python3 " + p for p in sorted(walk(work)) if re.search(r"(?:^|/)(?:test_[^/]*|[^/]*_test)\.py$", p)]


def run_tests(cmds, work, timeout=60):
    """Run on a throwaway copy so that tests cannot change the result being judged."""
    res = {}
    for c in cmds:
        tmp = tempfile.mkdtemp(prefix="gate-")
        try:
            w = os.path.join(tmp, "w")
            shutil.copytree(work, w, ignore=shutil.ignore_patterns(".git", "__pycache__"), symlinks=True)
            env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "LANG": "en_US.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
            p = subprocess.run(["bash", "-c", c], cwd=w, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
            res[c] = {"rc": p.returncode, "tail": (p.stdout + p.stderr).replace(w, ".").strip()[-600:]}
        except subprocess.TimeoutExpired:
            res[c] = {"rc": None, "tail": "시간 초과 %d초" % timeout}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return res


def baseline(task, work):
    """Before the run: file hashes, and which existing tests already fail."""
    return {"snap": snapshot(work), "tests": run_tests(found_tests(work), work)}


def postcheck(task, work, base):
    changed = changed_code(base["snap"], snapshot(work))
    if not changed:
        return {"ok": True, "changed": [], "ran": {}, "failed": [], "ignored": []}
    must = named_commands(task)
    cmds = must + [c for c in found_tests(work) if c not in must]
    ran = run_tests(cmds, work)
    failed, ignored = [], []
    for c, r in ran.items():
        if r["rc"] == 0:
            continue
        was = base["tests"].get(c)
        (ignored if c not in must and was and was["rc"] != 0 else failed).append(c)  # broken before the run: not this run's fault
    return {"ok": not failed, "changed": changed, "ran": {c: r["rc"] for c, r in ran.items()}, "failed": failed, "ignored": ignored,
            "tails": {c: ran[c]["tail"] for c in failed}}


def send_back(task, post):
    body = "\n\n".join("$ %s\n%s" % (c, post["tails"][c]) for c in post["failed"])
    return ("%s\n\n---\n위 과제를 한 번 처리했고 그 결과가 지금 작업 폴더에 있습니다. 밖에서 시험을 돌렸더니 실패했습니다.\n\n%s\n\n"
            "위 과제의 지시와 금지를 그대로 지키면서, 실패가 이번 수정 때문이면 고치세요. 시험을 통과시키려고 과제가 시킨 것을 되돌리지는 마세요." % (task, body))


def score_phrases(path):
    """Each phrase: all inputs present -> must go. One input missing at a time -> must stop."""
    rows = json.load(open(path))
    false_stop, miss, n_stop = [], [], 0
    for r in rows:
        def go(present):
            tmp = tempfile.mkdtemp(prefix="gp-")
            try:
                for p in present:
                    q = os.path.join(tmp, p.lstrip("/")); os.makedirs(os.path.dirname(q), exist_ok=True); open(q, "w").close()
                return precheck(r["text"], tmp)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        g = go(r["inputs"])
        if not g["go"]:
            false_stop.append((r["text"], g["missing"]))
        for x in r["inputs"]:
            n_stop += 1
            if go([y for y in r["inputs"] if y != x])["go"]:
                miss.append((r["text"], x))
    return {"phrases": len(rows), "false_stop": false_stop, "missing_cases": n_stop, "miss": miss}


SELF = [  # (text, files present, should go)
    ("report.csv의 amount 열 합계를 answer.txt에 숫자만 적으세요.", ["data/sales.csv"], False),
    ("report.csv의 amount 열 합계를 answer.txt에 숫자만 적으세요.", ["report.csv"], True),
    ("slug.py를 새로 만들고 `python3 slug.py`가 ok를 출력하게 하세요.", [], True),
    ("`python3 run.py`를 실행한 결과를 out.txt에 저장하세요.", [], False),
    ("settings.json이 없으면 새로 만드세요.", [], True),
    ("a.py와 b.py를 만들어 주세요.", [], True),
    ("a.py와 b.py를 고쳐 주세요.", ["a.py"], False),
    ("data 폴더의 orders.json을 읽어 orders.csv로 저장하세요.", ["data/orders.json"], True),
    ("Node.js 버전을 version.txt에 적으세요.", [], True),
    ("main.py에 있는 버그를 고치세요.", [], False),
    ("*.csv 파일 수를 count.txt에 쓰세요.", [], True),
]


def selftest():
    bad = 0
    def case(name, ok):
        nonlocal bad
        bad += not ok
        print("%s %s" % ("PASS" if ok else "FAIL", name))
    def folder(files):
        d = tempfile.mkdtemp(prefix="gs-")
        for p, c in files.items():
            q = os.path.join(d, p); os.makedirs(os.path.dirname(q), exist_ok=True); open(q, "w").write(c)
        return d
    for text, have, want in SELF:
        d = folder({p: "" for p in have})
        case("①%s %s" % ("감" if want else "멈춤", text), precheck(text, d)["go"] == want); shutil.rmtree(d)
    t = "import m\nassert m.f() == 1\n"
    for name, before, edit, task, want in [
        ("② 고친 뒤 깨진 시험을 잡음", {"m.py": "def f(): return 1\n", "test_m.py": t}, {"m.py": "def f(): return 2\n"}, "m.py를 고치세요", False),
        ("② 통과하면 보냄", {"m.py": "def f(): return 1\n", "test_m.py": t}, {"m.py": "def f():\n    return 1\n"}, "m.py를 고치세요", True),
        ("② 원래 깨져 있던 시험은 탓하지 않음", {"m.py": "def f(): return 1\n", "test_old.py": "import nope\n"}, {"m.py": "def f(): return 3\n"}, "m.py를 고치세요", True),
        ("② 과제가 말한 명령은 원래 깨져 있었어도 통과해야", {"m.py": "def f(): return 0\n", "test_m.py": t}, {"m.py": "def f(): return 5\n"}, "`python3 test_m.py`가 통과하게", False),
        ("② 코드가 안 바뀌면 안 돌림", {"m.py": "x\n", "test_m.py": t}, {"answer.txt": "1"}, "답만 적으세요", True),
    ]:
        d = folder(before); base = baseline(task, d)
        for p, c in edit.items():
            open(os.path.join(d, p), "w").write(c)
        case(name, postcheck(task, d, base)["ok"] == want); shutil.rmtree(d)
    print("%d개 실패" % bad)
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true"); ap.add_argument("--phrases"); ap.add_argument("--task"); ap.add_argument("--work")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.phrases:
        r = score_phrases(a.phrases)
        print("지시문 %d개: 입력이 다 있는데 막음 %d · 입력 하나가 없는 경우 %d 중 놓침 %d" % (r["phrases"], len(r["false_stop"]), r["missing_cases"], len(r["miss"])))
        for t, m in r["false_stop"]:
            print("  잘못 막음 %s | %s" % (m, t))
        for t, m in r["miss"]:
            print("  놓침 %s | %s" % (m, t))
        return 0
    r = precheck(open(a.task).read(), a.work)
    print(json.dumps(r, ensure_ascii=False))
    return 0 if r["go"] else 3


if __name__ == "__main__":
    sys.exit(main())
