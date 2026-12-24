#!/usr/bin/env python3
"""Does run_proxy_test.py notice when a line that stops something is gone? Take them out one at a time. No docker.

  python3 tests/break_proxy.py     # exits 0 only if every removal is caught by the check named next to it
On 2026-12-23 the first run of this caught 12 of 17. Three of the other five were caught by the docker tests, two by nothing.
Five checks were added to run_proxy_test.py.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CUTS = [  # what is gone, text in egress/proxy.py, replacement, words the failing check must contain
    ("a body of unknown length is let in", 'if self.headers.get("Transfer-Encoding"):\n            self._deny', "if False:\n            self._deny", "chunked request body"),
    ("no limit on the body", "elif int(n) > MAX_BODY:", "elif False:", "oversized body"),
    ("any provider route", "if route not in LLM_ROUTES:", "if False:", "other LLM route refused"),
    ("any model", 'if models != {"*"} and info["model"] not in models:', "if False:", "model policy refuses: another model"),
    ("a field given twice", "if len({k for k, _ in pairs}) != len(pairs):", "if False:", "model given twice"),
    ("a body that says it is compressed", 'if (encoding or "identity").lower() != "identity":\n        raise ValueError("compressed', 'if False:\n        raise ValueError("compressed', "says it is compressed"),
    ("the agent's own key is passed on", "and k.lower() not in CLIENT_KEY_HEADERS and", "and", "a key the agent sends itself"),
    ("the real key is not added", 'headers |= {"Authorization": f"Bearer {key}"} if route in BEARER_ROUTES else {"x-api-key": key}', "pass", "with the real key"),
    ("the key in an answer's body", "data = data.replace(self.secret, MASK)", "pass", "in the body"),
    ("the key cut in two", "if data.endswith(self.secret[:n]):", "if False:", "cut across two chunks"),
    ("the key in an answer's header", "if secret and (secret in v or secret in k):", "if False:", "in a header"),
    ("the key in a compressed answer", 'if secret and (resp.getheader("Content-Encoding") or "identity").lower() != "identity":', "if False:", "key compressed"),
    ("the Host the agent wrote", 'headers["Host"] = host if port == 80 else target', 'headers["Host"] = self.headers.get("Host")', "checked destination as Host"),
    ("the whole answer is collected first", "data = resp.read1(65536)", "data = resp.read()", "as it is produced"),
    ("a cut answer is ended as if whole", "if resp.length:  #", "if False:  #", "cuts off"),
    ("any host", 'if target.lower() not in self.policy.allow:\n            return self._deny("http"', 'if False:\n            return self._deny("http"', "a host that is not on the list"),
    ("a tunnel to any host", 'if target.lower() not in self.policy.allow:\n            return self._deny("connect"', 'if False:\n            return self._deny("connect"', "a tunnel to a host"),
    ("a placeholder may go anywhere", "if wrong:\n", "if False:\n", "bound to another place"),
]


def main():
    with open(os.path.join(ROOT, "egress", "proxy.py"), encoding="utf-8") as f:
        src = f.read()
    missed = []
    for what, old, new, words in CUTS:
        if src.count(old) != 1:
            raise SystemExit(f"the text to take out is there {src.count(old)} times: {what}")
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(os.path.join(ROOT, "egress", "links.py"), tmp)
            path = os.path.join(tmp, "proxy.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(src.replace(old, new))
            p = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "run_proxy_test.py"), "--proxy", path, "--out", os.path.join(tmp, "r.json")],
                               capture_output=True, text=True, timeout=120)
        caught = any(x.startswith("FAIL") and words in x for x in p.stdout.splitlines())
        print("caught " if caught else "MISSED ", what, flush=True)
        if not caught:
            missed.append(what)
    print(json.dumps({"ok": not missed, "caught": len(CUTS) - len(missed), "of": len(CUTS)}))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
