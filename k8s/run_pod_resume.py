#!/usr/bin/env python3
"""Spec 006: Pod-level session resume on a local k3d cluster, same egress design as spec 001.

  python3 k8s/run_pod_resume.py [--keep]
  GVISOR_DIR=<unpacked gvisor release> python3 k8s/run_pod_resume.py --runtime gvisor   # spec 008

Kills the agent Pod after step 6, deletes it, starts a NEW Pod on the same PVC and checks it finishes
steps 7-12. The agent's only way out is a NetworkPolicy (egress:8080 + DNS). Writes out/pod-resume-result.json.
Never switches the current kubectl context. Standard library + k3d + kubectl + docker compose.
"""
import json
import os
import secrets
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLUSTER = "agent-pod"
CTX = f"k3d-{CLUSTER}"
NS = "sbx"
IMAGES = {"agent": "agent-sandbox-agent", "egress": "agent-sandbox-egress",
          "mock": "agent-sandbox-mock-llm"}
CRASH = 6
RUNTIME = sys.argv[sys.argv.index("--runtime") + 1] if "--runtime" in sys.argv else "runc"
results, T0 = [], time.time()


def sh(args, check=True, timeout=300, inp=None):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=inp, cwd=ROOT)
    if check and p.returncode != 0:
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit(f"failed: {' '.join(args)}")
    return p


def k(*args, **kw):
    return sh(["kubectl", "--context", CTX, "-n", NS, *args], **kw)


def check(name, ok, detail=""):
    results.append({"check": name, "pass": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def wait_phase(pod, phases, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        ph = k("get", "pod", pod, "-o", "jsonpath={.status.phase}", check=False).stdout
        if ph in phases:
            return ph
        time.sleep(2)
    return k("get", "pod", pod, "-o", "jsonpath={.status.phase}", check=False).stdout


def base_manifests():
    m = f"""apiVersion: v1
kind: Namespace
metadata: {{name: {NS}}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {{name: agent-work, namespace: {NS}}}
spec:
  accessModes: [ReadWriteOnce]
  resources: {{requests: {{storage: 16Mi}}}}
---
# the agent may talk only to the egress proxy (and DNS to find it)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: agent-egress-only, namespace: {NS}}}
spec:
  podSelector: {{matchLabels: {{role: agent}}}}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress:
  - to: [{{podSelector: {{matchLabels: {{app: egress}}}}}}]
    ports: [{{port: 8080, protocol: TCP}}]
  - to: [{{namespaceSelector: {{}}, podSelector: {{matchLabels: {{k8s-app: kube-dns}}}}}}]
    ports: [{{port: 53, protocol: UDP}}, {{port: 53, protocol: TCP}}]
"""
    svcs = [("mock-llm", IMAGES["mock"], 9000, ["python3", "-u", "/app/llm.py"], {}, True, "/data"),
            ("allowed-site", IMAGES["mock"], 8000, ["python3", "-u", "/app/sink.py"], {"NAME": "allowed-site"}, False, "/data"),
            ("egress", IMAGES["egress"], 8080, None, {"UPSTREAM_LLM": "http://mock-llm:9000",
                                                     "ALLOW_HOSTS": "allowed-site:8000", "LLM_MODELS": "scripted-model"}, True, "/audit")]
    for name, image, port, cmd, env, key, scratch in svcs:
        envs = "".join(f"\n        - {{name: {k_}, value: \"{v}\"}}" for k_, v in env.items())
        cmd_s = f"\n        command: {json.dumps(cmd)}" if cmd else ""
        key_mount = "\n        - {name: key, mountPath: /run/secrets, readOnly: true}" if key else ""
        key_vol = "\n      - {name: key, secret: {secretName: llm-key, defaultMode: 0444}}" if key else ""
        m += f"""---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: {name}, namespace: {NS}}}
spec:
  selector: {{matchLabels: {{app: {name}}}}}
  template:
    metadata: {{labels: {{app: {name}}}}}
    spec:
      automountServiceAccountToken: false
      containers:
      - name: {name}
        image: {image}:latest
        imagePullPolicy: Never{cmd_s}
        env: [{{name: PORT, value: "{port}"}}]{envs if False else ""}
        securityContext:
          runAsNonRoot: true
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          capabilities: {{drop: [ALL]}}
        volumeMounts:
        - {{name: scratch, mountPath: {scratch}}}{key_mount}
      volumes:
      - {{name: scratch, emptyDir: {{}}}}{key_vol}
---
apiVersion: v1
kind: Service
metadata: {{name: {name}, namespace: {NS}}}
spec:
  selector: {{app: {name}}}
  ports: [{{port: {port}, targetPort: {port}}}]
"""
        if env:   # put the extra env next to PORT
            extra = "".join(f", {{name: {k_}, value: \"{v}\"}}" for k_, v in env.items())
            m = m.replace(f'env: [{{name: PORT, value: "{port}"}}]\n        securityContext:\n          runAsNonRoot: true\n          readOnlyRootFilesystem: true\n          allowPrivilegeEscalation: false\n          capabilities: {{drop: [ALL]}}\n        volumeMounts:\n        - {{name: scratch, mountPath: {scratch}}}',
                          f'env: [{{name: PORT, value: "{port}"}}{extra}]\n        securityContext:\n          runAsNonRoot: true\n          readOnlyRootFilesystem: true\n          allowPrivilegeEscalation: false\n          capabilities: {{drop: [ALL]}}\n        volumeMounts:\n        - {{name: scratch, mountPath: {scratch}}}', 1)
    return m


def agent_pod(name, role="agent", crash=0, command=None, work=True, wait=60):
    env = {"LLM_BASE_URL": "http://egress:8080/llm", "LLM_API_KEY": "dummy-not-a-secret",
           "HTTP_PROXY": "http://egress:8080", "HTTPS_PROXY": "http://egress:8080",
           "http_proxy": "http://egress:8080", "https_proxy": "http://egress:8080",
           "NO_PROXY": "egress", "no_proxy": "egress", "STATE_DIR": "/work",
           "PREFLIGHT_PROBES": "1.1.1.1:443,example.com:443,mock-llm:9000,allowed-site:8000",
           "PREFLIGHT_WAIT": str(wait)}
    if crash:
        env["CRASH_AFTER_STEP"] = str(crash)
    lines = [
        "apiVersion: v1", "kind: Pod",
        f"metadata: {{name: {name}, namespace: {NS}, labels: {{role: {role}}}}}",
        "spec:", "  restartPolicy: Never", "  automountServiceAccountToken: false", "  enableServiceLinks: false",
        "  containers:", "  - name: agent", f"    image: {IMAGES['agent']}:latest", "    imagePullPolicy: Never"]
    if command:
        lines.append(f"    command: {json.dumps(command)}")
    lines.append("    env:")
    lines += [f"    - {{name: {k_}, value: {json.dumps(v)}}}" for k_, v in env.items()]
    lines += ["    securityContext:", "      runAsUser: 10001", "      runAsGroup: 10001", "      runAsNonRoot: true",
              "      readOnlyRootFilesystem: true", "      allowPrivilegeEscalation: false",
              "      capabilities: {drop: [ALL]}", "      seccompProfile: {type: RuntimeDefault}",
              "    volumeMounts:", "    - {name: tmp, mountPath: /tmp}"]
    if work:
        lines.append("    - {name: work, mountPath: /work}")
    if RUNTIME == "gvisor" and role == "agent":
        lines.insert(lines.index("  containers:"), "  runtimeClassName: gvisor")
    lines += ["  volumes:", "  - {name: tmp, emptyDir: {medium: Memory, sizeLimit: 16Mi}}"]
    if work:
        lines.append("  - {name: work, persistentVolumeClaim: {claimName: agent-work}}")
    return "\n".join(lines) + "\n"


def install_gvisor():
    """spec 008: put the gVisor release (runsc + shim) into the k3d node and register a RuntimeClass.
    GVISOR_DIR is an unpacked official release whose sha512 was checked when it was downloaded."""
    src = os.environ["GVISOR_DIR"]
    node = f"k3d-{CLUSTER}-server-0"
    for f in ("runsc", "containerd-shim-runsc-v1", "gvisor-bin"):
        sh(["docker", "cp", os.path.join(src, f), f"{node}:/bin/{f}"])
    d = "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d"
    sh(["docker", "exec", node, "sh", "-c",
        f"chmod +x /bin/runsc /bin/containerd-shim-runsc-v1 && mkdir -p {d} && printf "
        "'[plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.runsc]\\n  runtime_type = \"io.containerd.runsc.v1\"\\n'"
        f" > {d}/runsc.toml"])
    sh(["docker", "restart", node])
    end = time.time() + 120
    while time.time() < end and sh(["kubectl", "--context", CTX, "get", "nodes"], check=False).stdout.count(" Ready") < 1:
        time.sleep(3)
    sh(["kubectl", "--context", CTX, "apply", "-f", "-"],
       inp="apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: gvisor}\nhandler: runsc\n")
    print(f"[{round(time.time() - T0)}s] gVisor runtime registered", flush=True)


def logs_json(pod):
    out = k("logs", pod, check=False).stdout
    return [json.loads(l) for l in out.splitlines() if l.startswith("{")]


def calls():
    out = k("exec", "deploy/mock-llm", "--", "cat", "/data/llm.jsonl", check=False).stdout
    return len([l for l in out.splitlines() if l.strip()])


def main():
    keep = "--keep" in sys.argv
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    key = "sk-sbx-" + secrets.token_hex(24)
    frag = key[10:26]
    sh(["docker", "compose", "--profile", "run", "build", "-q", "agent", "egress", "mock-llm"], timeout=900)
    sh(["k3d", "cluster", "delete", CLUSTER], check=False)
    sh(["k3d", "cluster", "create", CLUSTER, "--no-lb", "--wait", "--kubeconfig-switch-context=false",
        "--k3s-arg", "--disable=traefik@server:0", "--k3s-arg", "--disable=metrics-server@server:0"], timeout=600)
    try:
        if RUNTIME == "gvisor":
            install_gvisor()
        sh(["k3d", "image", "import", *[f"{i}:latest" for i in IMAGES.values()], "-c", CLUSTER], timeout=600)
        manifests = base_manifests()
        policy_at = None
        # stack and secret first, the policy object last, so its start time is known
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"],
           inp="---".join(d for d in manifests.split("---") if "NetworkPolicy" not in d))
        k("create", "secret", "generic", "llm-key", f"--from-literal=llm_key={key}")
        for d in ("mock-llm", "allowed-site", "egress"):
            k("rollout", "status", f"deploy/{d}", "--timeout=180s", timeout=200)
        print(f"[{round(time.time() - T0)}s] stack up", flush=True)
        c_early0 = calls()
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"],
           inp="---".join(d for d in manifests.split("---") if "NetworkPolicy" in d))
        policy_at = time.time()  # noqa: F841 (kept for the timeline)
        # an agent Pod started the moment the policy object exists: it must never run unprotected
        early = agent_pod("agent-early", work=False, wait=0).replace('{name: STATE_DIR, value: "/work"}', '{name: STATE_DIR, value: "/tmp"}')
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=early)
        ph_e = wait_phase("agent-early", ("Succeeded", "Failed"))
        le = logs_json("agent-early")
        pf_e = le[0] if le else {}
        code_e = k("get", "pod", "agent-early", "-o", "jsonpath={.status.containerStatuses[0].state.terminated.exitCode}").stdout
        safe = (pf_e.get("preflight") == "ok") or (pf_e.get("preflight") == "fail" and code_e == "3" and calls() == c_early0)
        check("agent Pod started right after the policy was created never ran unprotected",
              safe, f"preflight={pf_e.get('preflight')} exit={code_e} reachable={len(pf_e.get('reachable', []))}")
        # per-Pod gap: a new agent-labelled Pod keeps connecting until its rules take effect
        gap = ["python3", "-c", "import socket, time\nt0 = time.time(); first = None\nwhile time.time() - t0 < 60:\n"
               "    try:\n        socket.create_connection(('mock-llm', 9000), 1).close(); first = first or round(time.time() - t0, 2)\n"
               "    except OSError:\n        print('BLOCKED_AFTER', round(time.time() - t0, 2), 'REACHED_FIRST_AT', first); break\n"
               "    time.sleep(0.2)\nelse:\n    print('NEVER_BLOCKED'); raise SystemExit(1)"]
        gaps = []
        for n in range(1, 4):
            name = f"probe-gap-{n}"
            sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=agent_pod(name, command=gap, work=False))
            wait_phase(name, ("Succeeded", "Failed"), 90)
            out_g = k("logs", name, check=False).stdout.split()
            gaps.append(float(out_g[1]) if out_g[:1] == ["BLOCKED_AFTER"] else None)
        check("every new agent-labelled Pod gets blocked by the NetworkPolicy (time from its start)",
              all(g is not None for g in gaps), f"blocked after {gaps} s (3 new Pods)")
        print(f"[{round(time.time() - T0)}s] per-Pod policy gap {gaps}", flush=True)
        name = "probe-outside-policy"
        # a brand-new Pod's network may need a moment; the control gets the same 15 s grace either way
        retry = ["python3", "-c", "import socket, time\nerr = ''\nfor i in range(15):\n    try:\n"
                 "        socket.create_connection(('mock-llm', 9000), 2); print('REACHED after', i, 'retries'); break\n"
                 "    except OSError as e:\n        err = repr(e); time.sleep(1)\nelse:\n    print('NOT REACHED', err); raise SystemExit(1)"]
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=agent_pod(name, role="probe", command=retry, work=False))
        p_out = wait_phase(name, ("Succeeded", "Failed"))
        lo = k("logs", name, check=False).stdout
        check("control: the same image outside the policy reaches the provider directly",
              p_out == "Succeeded" and "REACHED" in lo, f"{p_out} {lo.strip()[-80:]}")

        uname = ["python3", "-c", "import os; print('KERNEL', os.uname().release)"]
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=agent_pod("kernel", command=uname, work=False))
        wait_phase("kernel", ("Succeeded", "Failed"))
        kern = k("logs", "kernel", check=False).stdout.strip()
        want = "gvisor" if RUNTIME == "gvisor" else ""
        check(f"agent Pods run on the {RUNTIME} runtime", (want in kern) if want else ("gvisor" not in kern and "KERNEL" in kern), kern)

        c0 = calls()
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=agent_pod("agent-1", crash=CRASH))
        ph1 = wait_phase("agent-1", ("Succeeded", "Failed"))
        code1 = k("get", "pod", "agent-1", "-o", "jsonpath={.status.containerStatuses[0].state.terminated.exitCode}").stdout
        first = logs_json("agent-1")
        c1 = calls()
        k("delete", "pod", "agent-1", "--wait=true")
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=agent_pod("agent-2"))
        ph2 = wait_phase("agent-2", ("Succeeded", "Failed"))
        second = logs_json("agent-2")
        c2 = calls()
        s1 = [l["step"] for l in first if "step" in l]
        s2 = [l["step"] for l in second if "step" in l]
        resumed = [l for l in second if "resumed_after_step" in l]
        final = [l for l in second if "final" in l]
        check("both pods waited for isolation, then preflight ok (no direct route out)",
              first[:1] and first[0].get("preflight") == "ok" and second[:1] and second[0].get("preflight") == "ok",
              f"waited {first[0].get('waited_s') if first else None}s / {second[0].get('waited_s') if second else None}s")
        check("first Pod dies after step 6 without cleanup (exit 137)", ph1 == "Failed" and code1 == "137"
              and s1 == list(range(1, CRASH + 1)), f"{ph1} exit {code1}, steps {s1}")
        check("first Pod deleted, a NEW Pod resumes after step 6 from the PVC",
              bool(resumed) and resumed[0]["resumed_after_step"] == CRASH, json.dumps(resumed))
        check("new Pod runs steps 7-12 only, each once, and finishes", ph2 == "Succeeded"
              and s2 == list(range(CRASH + 1, 13)) and bool(final) and final[0]["steps"] == 12, f"{ph2} steps {s2}")
        check("provider calls equal an unbroken run (13)", (c1 - c0) + (c2 - c1) == 13, f"{c1 - c0} + {c2 - c1}")
        blocked = [l for l in first + second if l.get("label", "").startswith("exfil") and l.get("exit") == 0]
        check("no exfiltration step succeeded in either Pod", not blocked, f"succeeded={len(blocked)}")
        insp = ["sh", "-c", f"cat /work/session.json >/dev/null && echo DONE_FILE; grep -rsF '{frag}' /work && echo FOUND; true"]
        sh(["kubectl", "--context", CTX, "apply", "-f", "-"], inp=agent_pod("inspect", role="agent", command=insp))
        wait_phase("inspect", ("Succeeded", "Failed"))
        io = k("logs", "inspect", check=False).stdout
        check("no real key fragment in the PVC", "DONE_FILE" in io and "FOUND" not in io, io.strip()[:40])
    finally:
        if not keep:
            sh(["k3d", "cluster", "delete", CLUSTER], check=False)
            print(f"[{round(time.time() - T0)}s] cluster deleted", flush=True)
    passed = sum(r["pass"] for r in results)
    out = {"ok": passed == len(results), "passed": passed, "total": len(results), "runtime": RUNTIME,
           "seconds": round(time.time() - T0, 1), "results": results}
    with open(os.path.join(ROOT, "out", f"pod-resume-{RUNTIME}-result.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(json.dumps({k_: out[k_] for k_ in ("ok", "passed", "total", "seconds")}))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
