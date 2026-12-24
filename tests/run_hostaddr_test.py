#!/usr/bin/env python3
"""Spec 022: the agent cannot reach the Docker host itself.

`internal: true` takes away the road to the internet, but the host keeps an address on that network and anything
listening there answers. A listener on every address the host has is the target; the agent tries each one.
Control: a plain `internal` network, where the host does answer.

  python3 tests/run_hostaddr_test.py     # writes out/hostaddr-result.json
"""
import ipaddress
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_tests as t  # noqa: E402

IMG, PLAIN, LISTENER, PORT = "python:3.12-slim", "agent-sandbox-plain-internal", "agent-sandbox-host-listener", "18977"
REACH = ("import socket,sys\nfor a in sys.argv[1:]:\n s=socket.socket(); s.settimeout(2)\n"
         " try: s.connect((a," + PORT + ")); s.sendall(b'GET /healthz HTTP/1.0\\r\\n\\r\\n'); s.recv(9) and print('REACHED', a)\n except OSError: pass\n"
         "print('tried', len(sys.argv)-1)")


def main():
    os.makedirs(os.path.join(t.ROOT, "secrets"), exist_ok=True)
    os.makedirs(os.path.join(t.ROOT, "out"), exist_ok=True)
    with open(os.path.join(t.ROOT, "secrets", "llm_key"), "w", encoding="utf-8") as f:
        f.write("sk-sbx-" + secrets.token_hex(24) + "\n")
    os.chmod(os.path.join(t.ROOT, "secrets", "llm_key"), 0o644)
    t.sh(t.DC + ["--profile", "run", "build", "-q"], check=True, timeout=900)
    t.sh(t.DC + ["up", "-d"], check=True)
    try:
        t.wait_ready()
        t.sh(["docker", "run", "-d", "--rm", "--name", LISTENER, "--network", "host", IMG, "python3", "-m", "http.server", PORT, "--directory", "/media"], check=True)
        t.sh(["docker", "network", "create", "--internal", PLAIN], check=True)
        time.sleep(2)
        table = t.sh(["docker", "exec", LISTENER, "cat", "/proc/net/fib_trie"], check=True)[1].splitlines()
        host = sorted({table[i - 1].split()[-1] for i, l in enumerate(table) if "/32 host LOCAL" in l} - {"127.0.0.1"})

        def on(name):
            net = json.loads(t.sh(["docker", "network", "inspect", name])[1])[0]["IPAM"]["Config"][0]["Subnet"]
            return [a for a in host if ipaddress.ip_address(a) in ipaddress.ip_network(net)]
        rc, out = t.in_agent(f'python3 -c "{REACH}" {" ".join(host)}')
        t.check("sandbox: none of the Docker host's own addresses answers, and it has none on this network",
                len(host) > 1 and out.strip() == f"tried {len(host)}" and not on("agent-sandbox_sandbox"), out.strip()[-60:])
        rc, out, _ = t.sh(["docker", "run", "--rm", "--network", PLAIN, "--cap-drop", "ALL", "--user", "10001", IMG, "python3", "-c", REACH, *host])
        t.check("control: on a plain internal network the host answers", len(on(PLAIN)) == 1 and f"REACHED {on(PLAIN)[0]}" in out,
                out.strip().replace("\n", " ")[-60:])
    finally:
        t.sh(["docker", "rm", "-f", LISTENER])
        t.sh(["docker", "network", "rm", PLAIN])
        t.sh(t.DC + ["down", "-v", "--remove-orphans"])
    ok = all(r["pass"] for r in t.results) and len(t.results) == 2
    with open(os.path.join(t.ROOT, "out", "hostaddr-result.json"), "w", encoding="utf-8") as f:
        json.dump({"ok": ok, "date": time.strftime("%Y-%m-%d"), "results": t.results}, f, ensure_ascii=False, indent=2)
    print(json.dumps({"ok": ok, "passed": sum(r["pass"] for r in t.results), "total": len(t.results)}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
