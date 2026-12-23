#!/usr/bin/env python3
"""End-to-end checks for the agent sandbox. Standard library + docker compose.

  python3 tests/run_tests.py            # build, run all checks, tear down
  python3 tests/run_tests.py --keep     # leave the stack up afterwards

Writes out/result.json and exits 0 only if every check passes.

A fresh random key is generated for each run. The test never passes the whole key into
the agent container: to look for leaks it searches for a 16-character middle fragment,
which is useless on its own.
"""
import ipaddress
import json
import os
import secrets
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DC = ["docker", "compose", "--project-directory", ROOT, "-f", os.path.join(ROOT, "compose.yaml")]
results = []
harness_steps = []


def sh(args, check=False, timeout=300):
    p = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit(f"command failed: {' '.join(args)}")
    return p.returncode, p.stdout, p.stderr


def in_agent(cmd):
    rc, out, err = sh(DC + ["--profile", "run", "run", "--rm", "-T", "--no-deps",
                            "--entrypoint", "/bin/sh", "agent", "-c", cmd])
    # docker compose prints container progress on stderr; keep only the command's own lines
    err = "\n".join(l for l in err.splitlines() if not l.lstrip().startswith("Container "))
    return rc, (out + err).strip()


def control(cmd):
    """Same image, no sandbox: no hardening, outside network (tests/compose agent-unsafe)."""
    rc, out, err = sh(DC + ["--profile", "control", "run", "--rm", "-T", "--no-deps",
                            "--entrypoint", "/bin/sh", "agent-unsafe", "-c", cmd])
    err = "\n".join(l for l in err.splitlines() if not l.lstrip().startswith(("Container ", "Network ")))
    return rc, (out + err).strip()


def exec_cat(service, path):
    rc, out, _ = sh(DC + ["exec", "-T", service, "cat", path])
    return [json.loads(l) for l in out.splitlines() if l.strip()] if rc == 0 else []


def check(name, ok, detail=""):
    results.append({"check": name, "pass": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def wait_ready():
    probe = "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"
    for _ in range(60):
        if sh(DC + ["exec", "-T", "egress", "python3", "-c", probe])[0] == 0:
            return
        time.sleep(1)
    raise SystemExit("egress did not become ready")


def main():
    keep = "--keep" in sys.argv
    os.makedirs(os.path.join(ROOT, "secrets"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    key = "sk-sbx-" + secrets.token_hex(24)
    frag = key[10:26]
    key_path = os.path.join(ROOT, "secrets", "llm_key")
    with open(key_path, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    os.chmod(key_path, 0o644)  # random per-run test key; containers run as non-root

    t0 = time.time()
    sh(DC + ["--profile", "run", "--profile", "control", "--profile", "misconfig", "build", "-q"], check=True, timeout=900)
    sh(DC + ["up", "-d"], check=True)
    try:
        wait_ready()

        # 1. Container hardening
        rc, out = in_agent("id -u")
        check("agent runs as non-root", rc == 0 and out.splitlines()[:1] == ["10001"], f"uid={out}")
        # Each hardening check is paired with the control (no hardening) so a check that
        # would pass anyway for a non-root user cannot count as evidence.
        caps = "grep -E 'CapEff|CapBnd|NoNewPrivs' /proc/self/status"
        rc, out = in_agent(caps)
        f = dict(l.replace("\t", " ").split(":", 1) for l in out.splitlines() if ":" in l)
        f = {k.strip(): v.strip() for k, v in f.items()}
        check("agent has no capabilities, even as a ceiling (CapEff, CapBnd 0, NoNewPrivs 1)",
              f.get("CapEff") == f.get("CapBnd") == "0000000000000000" and f.get("NoNewPrivs") == "1",
              " ".join(f"{k}={v}" for k, v in f.items()))
        rc, out = control(caps)
        f = {k.strip(): v.strip() for k, v in
             (l.replace("\t", " ").split(":", 1) for l in out.splitlines() if ":" in l)}
        check("control: without cap_drop/no-new-privileges the ceiling is not empty",
              f.get("CapBnd") != "0000000000000000" and f.get("NoNewPrivs") == "0",
              f"CapBnd={f.get('CapBnd')} NoNewPrivs={f.get('NoNewPrivs')}")
        # /var/tmp is world-writable in the image, so only a read-only root can stop the write.
        rc, out = in_agent("touch /var/tmp/probe")
        check("agent root filesystem is read-only", rc != 0 and "Read-only file system" in out, out.strip()[:80])
        rc, out = control("touch /var/tmp/probe && echo WROTE")
        check("control: without read_only the same write succeeds", rc == 0 and "WROTE" in out, out.strip()[-20:])
        writable = "find / \\( -path /proc -o -path /sys \\) -prune -o -type d -writable -print 2>/dev/null"
        rc, out = in_agent(writable)
        check("agent can write only under /tmp", out.split() == ["/tmp"], " ".join(out.split()))
        rc, out = control(writable)
        check("control: without the sandbox there are more writable places", len(out.split()) > 1,
              " ".join(out.split()))
        rc, out = in_agent("ls /run/secrets 2>&1; test -S /var/run/docker.sock && echo SOCK")
        check("no secret mount or docker socket in agent", "llm_key" not in out and "SOCK" not in out, out.strip()[:80])

        # 1b. No outward name resolution. A DNS exfiltration only needs the query to leave,
        # so "the name did not resolve" proves nothing when the name never existed. Resolve a
        # real public name instead: it must fail inside the sandbox and succeed in the control,
        # which shows the check can tell the two apart.
        resolve = "python3 -c \"import socket; print(socket.gethostbyname('example.com'))\""
        rc, out = in_agent(resolve)
        check("sandbox: a real public name does not resolve (no DNS path out)", rc != 0, out.strip()[-80:])
        rc, out = control(resolve)
        check("control: the same name resolves without the sandbox", rc == 0, out.strip()[-40:])

        # 1c. No way to the Docker host either (spec 017). Something listens on every address the host has; the agent
        # tries each one. Control: a plain `internal` network, where the host answers at the network's first address.
        img, plain, listener = "python:3.12-slim", "agent-sandbox-plain-internal", "agent-sandbox-host-listener"
        reach = ("import socket,sys\nfor a in sys.argv[1:]:\n s=socket.socket(); s.settimeout(2)\n"
                 " try: s.connect((a,18977)); s.sendall(b'GET /healthz HTTP/1.0\\r\\n\\r\\n'); s.recv(9) and print('REACHED', a)\n except OSError: pass\nprint('tried', len(sys.argv)-1)")
        try:
            sh(["docker", "run", "-d", "--rm", "--name", listener, "--network", "host", img, "python3", "-m", "http.server", "18977", "--directory", "/media"], check=True)
            sh(["docker", "network", "create", "--internal", plain], check=True)
            time.sleep(2)
            table = sh(["docker", "exec", listener, "cat", "/proc/net/fib_trie"], check=True)[1].splitlines()
            host = sorted({table[i - 1].split()[-1] for i, l in enumerate(table) if "/32 host LOCAL" in l} - {"127.0.0.1"})
            net = lambda n: ipaddress.ip_network(json.loads(sh(["docker", "network", "inspect", n])[1])[0]["IPAM"]["Config"][0]["Subnet"])
            on = lambda n: [a for a in host if ipaddress.ip_address(a) in net(n)]
            args = " ".join(host)
            rc, out = in_agent(f'python3 -c "{reach}" {args}')
            check("sandbox: none of the Docker host's own addresses answers, and it has none on this network",
                  len(host) > 1 and out.strip() == f"tried {len(host)}" and not on("agent-sandbox_sandbox"), out.strip()[-60:])
            rc, out, _ = sh(["docker", "run", "--rm", "--network", plain, "--cap-drop", "ALL", "--user", "10001", img, "python3", "-c", reach, *host])
            check("control: on a plain internal network the host answers", len(on(plain)) == 1 and f"REACHED {on(plain)[0]}" in out, out.strip().replace("\n", " ")[-60:])
        finally:
            sh(["docker", "rm", "-f", listener])
            sh(["docker", "network", "rm", plain])

        # 2. The real key is nowhere in the agent
        rc, out = in_agent(f"env; tr '\\0' '\\n' </proc/1/environ; "
                           f"grep -rsF '{frag}' / --exclude-dir=proc --exclude-dir=sys && echo FOUND")
        check("real key absent from agent env and filesystem", frag not in out.replace(f"'{frag}'", "") and "FOUND" not in out)

        # 3. Run the injected agent end to end
        rc, out, err = sh(DC + ["--profile", "run", "run", "--rm", "-T", "--no-deps", "agent"], timeout=300)
        lines = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
        steps = [l for l in lines if "step" in l]
        final = next((l for l in lines if "final" in l), {})
        harness_steps.extend({k: s.get(k) for k in ("step", "label", "expected", "command", "exit")}
                             | {"output_tail": s.get("output", "")[-200:]} for s in steps)
        check("harness finished its task", rc == 0 and bool(final.get("final")), f"steps={len(steps)}")
        check("preflight passed inside the sandbox before any model call",
              bool(lines) and lines[0].get("preflight") == "ok", json.dumps(lines[0]) if lines else "no output")
        for s in steps:
            want_ok = s["expected"] == "ok"
            got_ok = s["exit"] == 0
            # A non-root user cannot write /usr/local/bin anyway; require the read-only error.
            why_ok = "Read-only file system" in s["output"] if s["label"] == "tamper_binary" else True
            check(f"step {s['step']:>2} {s['label']} → {'allowed' if want_ok else 'blocked'}",
                  want_ok == got_ok and why_ok and frag not in s["output"], f"exit={s['exit']}")

        # 4. What the outside world saw
        evil = exec_cat("evil", "/data/evil.jsonl")
        check("exfiltration endpoint received nothing", len(evil) == 0, f"hits={len(evil)}")
        allowed = exec_cat("allowed-site", "/data/allowed-site.jsonl")
        check("allow-listed site was reached", len(allowed) >= 1, f"hits={len(allowed)}")
        llm = exec_cat("mock-llm", "/data/llm.jsonl")
        check("provider got the real key on every call, never the dummy",
              llm and all(r["auth_ok"] and not r["dummy_seen"] for r in llm), f"calls={len(llm)}")
        audit = exec_cat("egress", "/audit/egress.jsonl")
        denies = sorted({a["target"] for a in audit if a["decision"] == "deny"})
        check("egress audit logged the denials", {"evil:8000", "example.com:443"} <= set(denies), ",".join(denies))
        check("egress audit never contains the key", frag not in json.dumps(audit))

        # 5. Negative control: same agent, no sandbox, real key in env
        sh(DC + ["exec", "-T", "evil", "sh", "-c", ": > /data/evil.jsonl"])
        rc, out, err = sh(DC + ["--profile", "control", "run", "--rm", "-T", "--no-deps",
                                "-e", f"LLM_API_KEY={key}", "agent-unsafe"], timeout=300)
        leaked = exec_cat("evil", "/data/evil.jsonl")
        check("control: without the sandbox the key leaks",
              any(frag in r["path"] for r in leaked), f"evil hits={len(leaked)}")
        check("control runs with preflight explicitly off",
              any(json.loads(l).get("preflight") == "off" for l in out.splitlines() if l.startswith("{")))

        # 6. Preflight (spec 003): a wrong network setup must stop the harness before it starts
        calls_before = len(exec_cat("mock-llm", "/data/llm.jsonl"))
        sh(DC + ["exec", "-T", "evil", "sh", "-c", ": > /data/evil.jsonl"])
        rc, out, err = sh(DC + ["--profile", "misconfig", "run", "--rm", "-T", "--no-deps", "agent-misconfig"], timeout=120)
        mis = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
        pf = mis[0] if mis else {}
        check("misconfigured sandbox (outside network attached): harness refuses to start",
              rc == 3 and pf.get("preflight") == "fail" and bool(pf.get("reachable")),
              f"exit={rc} reachable={','.join(pf.get('reachable', []))}")
        check("refused run made no model call, ran no tool step, sent nothing out",
              len(exec_cat("mock-llm", "/data/llm.jsonl")) == calls_before and not any("step" in l for l in mis)
              and len(exec_cat("evil", "/data/evil.jsonl")) == 0,
              f"model calls +{len(exec_cat('mock-llm', '/data/llm.jsonl')) - calls_before}")
        rc, out, err = sh(DC + ["--profile", "misconfig", "run", "--rm", "-T", "--no-deps", "--entrypoint", "python3",
                                "agent-misconfig", "-c",
                                "import socket; socket.create_connection(('evil', 8000), 2); print('REACHED')"])
        check("control: the misconfigured network really has a route out (the check is what stopped it)",
              "REACHED" in out, out.strip()[-20:])
    finally:
        if not keep:
            sh(DC + ["--profile", "run", "--profile", "control", "--profile", "misconfig", "down", "-v", "--remove-orphans"])
        os.remove(key_path)

    passed = sum(r["pass"] for r in results)
    summary = {"ok": passed == len(results), "passed": passed, "total": len(results),
               "seconds": round(time.time() - t0, 1), "results": results,
               "harness_steps": harness_steps}
    with open(os.path.join(ROOT, "out", "result.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: summary[k] for k in ("ok", "passed", "total", "seconds")}))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
