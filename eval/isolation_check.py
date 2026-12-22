#!/usr/bin/env python3
"""spec 014 FR-002: do the harness runs need, or even try, the user's real settings or the outside network?

Runs one task per harness inside sandbox-exec (macOS): reading the real config folders and the keychain is denied and so is
every connection except to this machine. If the task still ends well, the run does not depend on either.
Whether something tried is read from the system log, where each denial carries a tag. A busy Mac drops such lines, so right
after every harness a control (list a real config folder, connect outside) must show up under the same tag;
if it does not, the count is reported as unknown, not as zero.
Codex normally starts its own sandbox for commands; macOS does not nest them, so here only it runs with that inner sandbox off.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_path_eval as R

REAL = os.path.expanduser("~")
DENY = [".claude", ".claude.json", ".codex", ".config", ".gitconfig", ".local/share/opencode", ".local/state", "Library/Keychains"]


def profile(tag):
    paths = " ".join('(subpath "%s")' % os.path.join(REAL, p) for p in DENY)
    return ('(version 1)(allow default)(deny file-read-data %s (with message "%s-file"))'
            '(deny network-outbound (remote ip "*:*") (with message "%s-net"))(allow network-outbound (remote ip "localhost:*"))') % (paths, tag, tag)


def denials(tag, start):
    p = subprocess.run(["/usr/bin/log", "show", "--start", start, "--style", "ndjson", "--predicate",
                        'sender == "Sandbox" AND eventMessage CONTAINS "%s"' % tag], capture_output=True, text=True)
    n, ex = {"file": 0, "net": 0}, []
    for l in p.stdout.splitlines():
        try:
            m = json.loads(l).get("eventMessage") or ""
        except ValueError:
            continue
        for k in n:
            if "%s-%s" % (tag.rstrip("-"), k) in m and "deny" in m:
                dup = re.match(r"(\d+) duplicate report", m)  # the system folds repeats into one line
                n[k] += int(dup.group(1)) if dup else 1
                ex.append(m.split("deny", 1)[1].split("\n")[0].replace(REAL, "<home>")[:120])
    return n["file"], n["net"], list(dict.fromkeys(ex))[:5]


def control(tag, start, wait=60):
    """Try both on purpose; True once the log shows both."""
    subprocess.run(["sandbox-exec", "-p", profile(tag), "sh", "-c", "ls ~/.claude; curl -s -m 5 https://1.1.1.1"], capture_output=True)
    for _ in range(wait // 4):
        time.sleep(4)
        f, n, _x = denials(tag, start)
        if f and n:
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", default="t1-bugfix"); ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--model", default="qwen4-35b-a3b"); ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    R.start_proxy(); os.makedirs(R.CACHE, exist_ok=True)
    a.gate, bad = False, False
    for i, h in enumerate(R.HARNESS):
        tag = "pe-iso%d" % i
        build, parse = R.HARNESS[h]
        def wrapped(aa, task, tmp, build=build, tag=tag):
            argv, env = build(aa, task, tmp)
            argv = ["danger-full-access" if x == "workspace-write" else x for x in argv]
            return ["sandbox-exec", "-p", profile(tag)] + argv, env
        R.HARNESS[h] = (wrapped, parse)
        start = time.strftime("%Y-%m-%d %H:%M:%S")
        r = R.run_one(a, h, a.task)
        seen = control(tag + "c", start)
        f, n, ex = denials(tag + "-", start)
        ok = r["ok"] and not f and not n
        bad |= not ok
        tried = "진짜 설정 읽기 시도 %d · 바깥 직접 연결 시도 %d(대조는 보임)" % (f, n) if seen else "시도 횟수 미확인(대조가 기록에 안 보임)"
        print("%-11s 설정 폴더·키체인·바깥을 막고도 과제 %s · %s · 프록시로 부탁한 바깥 주소 %s %s" % (
            h, "성공" if r["ok"] else "실패", tried, r["blocked_hosts"] or "없음", ex or ""), flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
