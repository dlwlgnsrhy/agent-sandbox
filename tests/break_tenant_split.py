#!/usr/bin/env python3
"""Does run_tenant_test.py notice a broken split? Break it on purpose, one way at a time, in a temporary copy.

  python3 tests/break_tenant_split.py     # exits 0 only if every break is caught by the check named next to it
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BREAKS = [  # what is broken, file, text, replacement, a word the failing line must contain
    ("the host keeps its address on agent networks", "tenants/render.py", "def network(net, host_too=True)", "def network(net, host_too=False)", "docker_host"),
    ("agents of a tenant share one work volume", "tenants/render.py", 'f"work-{a}", f"team-{t}")', 'f"work-{next(iter(tenant[\'agents\']))}", f"team-{t}")', "peer_files"),
    ("the gateway believes a header the agent wrote", "egress/proxy.py", "        if self._stranger() or self._framing_refused():",
     "        self.policy = next((p for p in CALLERS.values() if self.headers.get('X-Agent') == p.who['agent']), self.policy)\n"
     "        if self._stranger() or self._framing_refused():", "site_of_forged"),
    ("agents of a tenant share one allow list", "tenants/render.py", 'if k != "harness"}})', 'if k != "harness"}, "allow": sorted({h for s in tenant["agents"].values() for h in s["allow"]})})', "site_of"),
    ("a restarted gateway forgets what was spent", "egress/proxy.py", "        resume_budgets(CALLERS, AUDIT_FILE)", "        pass", "restarted gateway"),
]


def main():
    missed = []
    for what, path, old, new, word in BREAKS:
        with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, "out")) as tmp:   # under the repo: Docker must be able to mount it
            copy = os.path.join(tmp, "repo")
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "out", "secrets", "__pycache__"))
            os.makedirs(os.path.join(copy, "out"))
            for p, a, b in ((path, old, new), ("tests/run_tenant_test.py", "for flat in (False, True):", "for flat in (False,):")):
                with open(os.path.join(copy, p), encoding="utf-8") as f:
                    s = f.read()
                if s.count(a) != 1:
                    raise SystemExit(f"cannot break {p}: text found {s.count(a)} times")
                with open(os.path.join(copy, p), "w", encoding="utf-8") as f:
                    f.write(s.replace(a, b))
            r = subprocess.run([sys.executable, "tests/run_tenant_test.py"], cwd=copy, capture_output=True, text=True)
            hit = [x for x in r.stdout.splitlines() if x.startswith("FAIL") and word in x]
            print(("caught  " if r.returncode and hit else "MISSED  ") + what + (f"  [{hit[0][:150]}]" if hit else ""), flush=True)
            r.returncode and hit or missed.append(what)
    subprocess.run("docker volume ls -q --filter name=agent-sandbox-tenants_ | xargs docker volume rm", shell=True, capture_output=True)
    print(json.dumps({"ok": not missed, "caught": len(BREAKS) - len(missed), "of": len(BREAKS)}))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
