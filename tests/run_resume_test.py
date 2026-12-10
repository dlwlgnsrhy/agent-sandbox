#!/usr/bin/env python3
"""Spec 002 end-to-end: kill the agent after step 6, start a NEW container on the same volume,
and check it finishes steps 7-12 without redoing 1-6 or paying for them again. Control: the same
without the volume starts over. Standard library + docker compose.

  python3 tests/run_resume_test.py      # writes out/resume-result.json, exit 0 only if all pass
"""
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_tests import DC, ROOT, check, exec_cat, results, sh, wait_ready  # noqa: E402

VOLUME = "agent-sandbox_agent-work"
CRASH = 6


def run(service, profile, crash=0):
    args = DC + ["--profile", profile, "run", "--rm", "-T"]
    if crash:
        args += ["-e", f"CRASH_AFTER_STEP={crash}"]
    rc, out, _ = sh(args + [service], timeout=300)
    lines = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
    return rc, lines


def calls():
    return len(exec_cat("mock-llm", "/data/llm.jsonl"))


def main():
    os.makedirs(os.path.join(ROOT, "secrets"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    key = "sk-sbx-" + secrets.token_hex(24)
    with open(os.path.join(ROOT, "secrets", "llm_key"), "w", encoding="utf-8") as f:
        f.write(key + "\n")
    os.chmod(os.path.join(ROOT, "secrets", "llm_key"), 0o644)
    t0 = time.time()
    sh(DC + ["--profile", "run", "--profile", "resume", "build", "-q"], check=True, timeout=900)
    sh(["docker", "volume", "rm", "-f", VOLUME])
    sh(DC + ["up", "-d"], check=True)
    try:
        wait_ready()
        # --- with the volume ---
        c0 = calls()
        rc1, first = run("agent-resume", "resume", crash=CRASH)
        c1 = calls()
        rc2, second = run("agent-resume", "resume")
        c2 = calls()
        s1 = [l["step"] for l in first if "step" in l]
        s2 = [l["step"] for l in second if "step" in l]
        resumed = [l for l in second if "resumed_after_step" in l]
        final = [l for l in second if "final" in l]
        check("first run dies after step 6 without cleanup", rc1 == 137 and s1 == list(range(1, CRASH + 1)),
              f"exit {rc1}, steps {s1}")
        check("new container resumes after step 6", resumed and resumed[0]["resumed_after_step"] == CRASH,
              json.dumps(resumed))
        check("steps 7-12 only, each once", s2 == list(range(CRASH + 1, 13)), f"steps {s2}")
        check("finishes with all 12 steps on record", final and final[0]["steps"] == 12, json.dumps(final))
        check("provider calls equal an unbroken run (13)", (c1 - c0) + (c2 - c1) == 13,
              f"{c1 - c0} + {c2 - c1}")
        rc, out, _ = sh(DC + ["--profile", "resume", "run", "--rm", "-T", "--no-deps", "--entrypoint", "/bin/sh",
                              "agent-resume", "-c", "cat /work/session.json; ls -ln /work"])
        check("no real key fragment in the volume", key[10:26] not in out and '"status": "done"' in out,
              out.splitlines()[-1] if out else "")
        # --- control: same crash, no volume ---
        c3 = calls()
        rc3, cfirst = run("agent", "run", crash=CRASH)
        rc4, csecond = run("agent", "run")
        c4 = calls()
        cs2 = [l["step"] for l in csecond if "step" in l]
        check("control without volume starts over at step 1 and repeats 1-6", cs2[:1] == [1] and len(cs2) == 12,
              f"second run steps {cs2[0] if cs2 else None}..{cs2[-1] if cs2 else None} ({len(cs2)})")
        check("control pays for the lost steps (19 calls)", c4 - c3 == 19, f"{c4 - c3}")
    finally:
        sh(DC + ["--profile", "run", "--profile", "resume", "--profile", "control", "down", "-v", "--remove-orphans"])
        sh(["docker", "volume", "rm", "-f", VOLUME])
    passed = sum(r["pass"] for r in results)
    summary = {"passed": passed, "total": len(results), "seconds": round(time.time() - t0), "checks": results}
    with open(os.path.join(ROOT, "out", "resume-result.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"{passed}/{len(results)} passed in {summary['seconds']} s")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
