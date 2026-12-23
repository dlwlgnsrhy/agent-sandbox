#!/usr/bin/env python3
"""Spec 006 FR-006..009: how long does a new Pod reach places its NetworkPolicy should block?

  python3 k8s/run_pod_gap.py [--pods 20]

Every attempt is kept (start, end, result), so "never reached" and "reached until t" cannot be mixed up.
Uses the agent image that is already there; builds nothing. Never switches the kubectl context.
"""
import datetime
import json
import os
import sys
import time

import run_pod_resume as R

R.CLUSTER, R.CTX = "agent-gap", "k3d-agent-gap"
PODS = int(sys.argv[sys.argv.index("--pods") + 1]) if "--pods" in sys.argv else 20
PROBE = """
import json, socket, sys, threading, time
t0, rows = time.time(), {}
def go(name, host, port):
    r = rows[name] = []
    while time.time() - t0 < 6:
        a = time.time() - t0
        s = socket.socket(); s.settimeout(.5)
        try: s.connect((host, port)); got = "reached"
        except Exception as e: got = type(e).__name__
        s.close(); r.append([round(a, 3), round(time.time() - t0, 3), got]); time.sleep(.02)
ts = [threading.Thread(target=go, args=x) for x in (("inside", sys.argv[1], 9000), ("internet", "1.1.1.1", 443))]
[t.start() for t in ts]; [t.join() for t in ts]
print(json.dumps(rows))
"""
SERVER = f"""apiVersion: v1
kind: Pod
metadata: {{name: target, namespace: {R.NS}, labels: {{app: target}}}}
spec:
  automountServiceAccountToken: false
  containers:
  - {{name: t, image: "{R.IMAGES['agent']}:latest", imagePullPolicy: Never, workingDir: /tmp,
     command: [python3, -m, http.server, "9000"]}}
---
apiVersion: v1
kind: Service
metadata: {{name: target, namespace: {R.NS}}}
spec: {{selector: {{app: target}}, ports: [{{port: 9000}}]}}
"""


def read(rows):
    """One Pod, one place: reached at all, the end of the last success, the first failure after it."""
    ok = [r for r in rows if r[2] == "reached"]
    if not ok:
        return {"reached": False, "tries": len(rows)}
    after = [r for r in rows if r[0] > ok[-1][0]]
    return {"reached": True, "last_reached": ok[-1][1], "blocked_from": after[0][0] if after else None,
            "failed_before_first": sum(r[0] < ok[0][0] for r in rows), "tries": len(rows), "successes": len(ok)}


def pod(name, role, ip):
    R.sh(["kubectl", "--context", R.CTX, "apply", "-f", "-"],
         inp=R.agent_pod(name, role=role, command=["python3", "-c", PROBE, ip], work=False))
    phase = R.wait_phase(name, ("Succeeded", "Failed"), 90)
    rows = json.loads(R.k("logs", name).stdout)
    R.k("delete", "pod", name, "--wait=false")
    got = {place: read(r) for place, r in rows.items()}
    print(name, phase, json.dumps(got), flush=True)
    return {"pod": name, "role": role, "read": got, "rows": rows}


def main():
    out = {"at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "load1": os.getloadavg()[0]}
    R.sh(["k3d", "cluster", "delete", R.CLUSTER], check=False)
    try:
        R.sh(["k3d", "cluster", "create", R.CLUSTER, "--no-lb", "--wait", "--kubeconfig-switch-context=false",
              "--k3s-arg", "--disable=traefik@server:0", "--k3s-arg", "--disable=metrics-server@server:0"], timeout=600)
        R.sh(["k3d", "image", "import", R.IMAGES["agent"] + ":latest", "-c", R.CLUSTER], timeout=600)
        policy = [d for d in R.base_manifests().split("---") if "kind: Namespace" in d or "kind: NetworkPolicy" in d]
        R.sh(["kubectl", "--context", R.CTX, "apply", "-f", "-"], inp="\n---\n".join(policy + [SERVER]))
        R.k("wait", "--for=condition=Ready", "pod/target", "--timeout=120s", timeout=150)
        ip = R.k("get", "svc", "target", "-o", "jsonpath={.spec.clusterIP}").stdout
        out["k3s"] = R.sh(["kubectl", "--context", R.CTX, "version", "-o", "json"], check=False).stdout
        out["k3s"] = json.loads(out["k3s"] or "{}").get("serverVersion", {}).get("gitVersion")
        time.sleep(10)  # the policy itself has long been in place; only the Pod is new
        out["pods"] = [pod("control-1", "probe", ip)] + [pod(f"new-{n}", "agent", ip) for n in range(1, PODS + 1)]
        out["pods"].append(pod("control-2", "probe", ip))
    finally:
        R.sh(["k3d", "cluster", "delete", R.CLUSTER], check=False)
    controls = [p for p in out["pods"] if p["role"] == "probe"]
    valid = all(r["read"][x]["reached"] and r["rows"][x][-1][2] == "reached" for r in controls for x in r["rows"])
    out["valid"] = valid
    path = os.path.join(R.ROOT, "out", f"pod-gap-{out['at'][:10]}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f)
    for x in ("inside", "internet"):
        new = [p["read"][x] for p in out["pods"] if p["role"] == "agent"]
        hit = sorted(r["last_reached"] for r in new if r["reached"])
        print(x, f"reached {len(hit)}/{len(new)}", "last reached", hit, "still open at the end",
              sum(r["reached"] and r["blocked_from"] is None for r in new))
    print("valid" if valid else "INVALID: a control Pod could not reach", path)
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
