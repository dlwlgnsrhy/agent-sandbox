#!/usr/bin/env python3
"""Does test_links.py notice a broken rule? Break each one on purpose in a temporary copy (spec 018).

  python3 tests/break_links.py     # exits 0 only if every break is caught by the check named next to it
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BREAKS = [  # what is broken, file, text, replacement, a phrase the failing line must contain
    ("only the next agent is looked at, not who the work started with", "links.py", "if self.line(me)[0] not in self.by[me].asks[to]:", "if False:", "cannot get at a4 by way of a2"),
    ("a loop is not noticed", "links.py", "            if to in line:", "            if False:", "is a loop and refused"),
    ("no limit on handing on", "links.py", "if len(line) > MAX_HOPS:", "if False:", "three times at most"),
    ("the work is over as soon as the answer is in", "links.py", "                while line.recv(65536):\n                    pass", "                pass", "still counts as a1's work"),
    ("a slow agent is released when the asker gives up", "links.py", '        raise No(504, -32055, "that agent took too long", "timeout") from None',
     '        done()\n        raise No(504, -32055, "that agent took too long", "timeout") from None', "stays taken until it is gone"),
    ("an agent that takes in work may start work of its own", "proxy.py", "if any(w not in by or by[w].card for", "if any(w not in by for", "for an agent that takes in work itself"),
    ("the refusal gives the reason away", "links.py", 'raise No(404, -32050, "no such agent", why)', 'raise No(404, -32050, why, why)', "cannot get at a4 by way of a2"),
    ("the list shows everybody", "links.py", "if not self.closed(me, n)]", "]", "shown a3 only"),
    ("the gateway believes a header the agent wrote", "links.py", '    me, path = h.policy.who["agent"], h.path.split("?")[0]',
     '    me, path = h.headers.get("X-Agent") or h.policy.who["agent"], h.path.split("?")[0]', "headers naming somebody else"),
    ("only the working agent pays", "proxy.py", "*([self.sponsor] if self.sponsor else [])", "", "taken from a1's budget too"),
    ("a restart forgets who the work was for", "proxy.py", 'for n in (r.get("agent"), r.get("for")) if n in by', 'for n in (r.get("agent"),) if n in by', "a1's budget is still used up"),
]


def main():
    missed = []
    for what, name, old, new, phrase in BREAKS:
        with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, "out")) as tmp:   # under the repo: Docker must be able to mount it
            copy = os.path.join(tmp, "repo")
            for d in ("egress", "tests"):
                shutil.copytree(os.path.join(ROOT, d), os.path.join(copy, d), ignore=shutil.ignore_patterns("__pycache__"))
            path = os.path.join(copy, "egress", name)
            with open(path, encoding="utf-8") as f:
                s = f.read()
            if s.count(old) != 1:
                raise SystemExit(f"cannot break {name}: text found {s.count(old)} times: {old}")
            with open(path, "w", encoding="utf-8") as f:
                f.write(s.replace(old, new))
            r = subprocess.run([sys.executable, "tests/test_links.py"], cwd=copy, capture_output=True, text=True)
            hit = [x for x in r.stdout.splitlines() if x.startswith("FAIL") and phrase in x]
            print(("caught  " if r.returncode and hit else "MISSED  ") + what, flush=True)
            if not hit:
                print(r.stdout[-600:] + r.stderr[-600:])
                missed.append(what)
    print(json.dumps({"ok": not missed, "caught": len(BREAKS) - len(missed), "of": len(BREAKS)}))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
