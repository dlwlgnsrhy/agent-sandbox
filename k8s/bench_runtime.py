#!/usr/bin/env python3
"""Spec 010: what gVisor costs. The same agent-like Pod (spec 004 harness image, same limits) on runc vs gVisor.

  GVISOR_DIR=<unpacked gvisor release> python3 k8s/bench_runtime.py [--rounds 5] [--reps 3] [--keep]

Rounds alternate the order (runc first, then gVisor first, ...). Each Pod runs every workload --reps times.
Writes out/bench-runtime-<date>.json (raw samples, medians, gVisor/runc ratio). Never switches the kubectl context.
Single k3d node inside Docker Desktop's Linux VM on a Mac: relative numbers only.
"""
import datetime
import json
import os
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_pod_resume as base  # noqa: E402
import run_pod_claude as rpc  # noqa: E402  (build_images, create_cluster, image names)

base.CLUSTER = "agent-bench"
base.CTX = f"k3d-{base.CLUSTER}"
base.NS = NS = "bench"
ROOT = base.ROOT
IMAGE = rpc.base.IMAGES["agent"]
sh, k = base.sh, base.k
ROUNDS = int(sys.argv[sys.argv.index("--rounds") + 1]) if "--rounds" in sys.argv else 5
REPS = int(sys.argv[sys.argv.index("--reps") + 1]) if "--reps" in sys.argv else 3
N_FILES, N_PROC, N_PY, N_NODE, N_CLAUDE = 2000, 500, 20, 10, 3

# runs inside the Pod; prints one JSON line {workload: [seconds per rep]}
BENCH = r'''
import json, os, shutil, subprocess, sys, time
N_FILES, N_PROC, N_PY, N_NODE, N_CLAUDE, REPS = %s
def t(fn):
    t0 = time.perf_counter(); fn(); return round(time.perf_counter() - t0, 4)
def files(root):
    d = os.path.join(root, "bench"); os.makedirs(d, exist_ok=True); data = b"x" * 1024
    for i in range(N_FILES):
        with open(f"{d}/f{i}", "wb") as f: f.write(data)
    for i in range(N_FILES):
        with open(f"{d}/f{i}", "rb") as f: f.read()
    for i in range(N_FILES): os.unlink(f"{d}/f{i}")
    os.rmdir(d)
def spawn(argv, n):
    for _ in range(n): subprocess.run(argv, check=True)
def cpu():
    s = 0
    for i in range(30_000_000): s += i * i
out = {k: [] for k in ("files_tmp", "files_disk", "spawn_true", "spawn_sh", "cpu_loop",
                       "python_start", "node_start", "claude_version")}
for _ in range(REPS):
    out["files_tmp"].append(t(lambda: files("/tmp")))
    out["files_disk"].append(t(lambda: files("/scratch")))
    out["spawn_true"].append(t(lambda: spawn(["/bin/true"], N_PROC)))
    out["spawn_sh"].append(t(lambda: spawn(["/bin/sh", "-c", ":"], N_PROC)))
    out["cpu_loop"].append(t(cpu))
    out["python_start"].append(round(t(lambda: spawn([sys.executable, "-c", "pass"], N_PY)) / N_PY, 4))
    out["node_start"].append(round(t(lambda: spawn(["node", "-e", "0"], N_NODE)) / N_NODE, 4))
    out["claude_version"].append(round(t(lambda: spawn(["claude", "--version"], N_CLAUDE)) / N_CLAUDE, 4))
print("BENCH " + json.dumps({"kernel": os.uname().release, "results": out}), flush=True)
''' % repr((N_FILES, N_PROC, N_PY, N_NODE, N_CLAUDE, REPS))

UNITS = {"files_tmp": f"{N_FILES} files create+write+read+delete, /tmp (memory emptyDir)",
         "files_disk": f"{N_FILES} files create+write+read+delete, disk emptyDir",
         "spawn_true": f"{N_PROC} x /bin/true", "spawn_sh": f"{N_PROC} x sh -c :",
         "cpu_loop": "30M-step Python loop (CPU only)", "python_start": "python3 -c pass, per start",
         "node_start": "node -e 0, per start", "claude_version": "claude --version, per start",
         "pod_lifecycle": "Pod create -> Succeeded (/bin/true), outside wall clock"}


def pod(name, runtime, command):
    lines = ["apiVersion: v1", "kind: Pod", f"metadata: {{name: {name}, namespace: {NS}, labels: {{role: bench}}}}",
             "spec:", "  restartPolicy: Never", "  automountServiceAccountToken: false", "  enableServiceLinks: false"]
    if runtime == "gvisor":
        lines.append("  runtimeClassName: gvisor")
    lines += ["  containers:", "  - name: agent", f"    image: {IMAGE}:latest", "    imagePullPolicy: Never",
              f"    command: {json.dumps(command)}", "    env: [{name: HOME, value: /tmp}]",
              "    resources: {limits: {cpu: '1', memory: 768Mi}, requests: {cpu: '1', memory: 768Mi}}",
              "    securityContext:", "      runAsUser: 10001", "      runAsGroup: 10001", "      runAsNonRoot: true",
              "      readOnlyRootFilesystem: true", "      allowPrivilegeEscalation: false",
              "      capabilities: {drop: [ALL]}", "      seccompProfile: {type: RuntimeDefault}",
              "    volumeMounts:", "    - {name: tmp, mountPath: /tmp}", "    - {name: scratch, mountPath: /scratch}",
              "  volumes:", "  - {name: tmp, emptyDir: {medium: Memory, sizeLimit: 128Mi}}",
              "  - {name: scratch, emptyDir: {sizeLimit: 128Mi}}"]
    return "\n".join(lines) + "\n"


def run_pod(name, runtime, command, timeout=900):
    t0 = time.time()
    sh(["kubectl", "--context", base.CTX, "apply", "-f", "-"], inp=pod(name, runtime, command))
    k("wait", f"pod/{name}", "--for=jsonpath={.status.phase}=Succeeded", f"--timeout={timeout}s",
      check=False, timeout=timeout + 30)
    wall = round(time.time() - t0, 3)
    phase = k("get", "pod", name, "-o", "jsonpath={.status.phase}", check=False).stdout
    logs = k("logs", name, check=False).stdout
    k("delete", "pod", name, "--wait=true", check=False)
    return phase, wall, logs


def main():
    keep = "--keep" in sys.argv
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    rpc.build_images()
    rpc.create_cluster(base.CLUSTER)
    samples = {r: {w: [] for w in UNITS} for r in ("runc", "gvisor")}
    kernels, env = {}, {}
    try:
        base.install_gvisor()
        sh(["k3d", "image", "import", f"{IMAGE}:latest", "-c", base.CLUSTER], timeout=900)
        sh(["kubectl", "--context", base.CTX, "create", "namespace", NS])
        node = f"k3d-{base.CLUSTER}-server-0"
        env = {"docker": sh(["docker", "info", "--format", "{{.NCPU}} cpus, {{.MemTotal}} bytes, server {{.ServerVersion}}, "
                             "kernel {{.KernelVersion}}, {{.OperatingSystem}}"]).stdout.strip(),
               "k3s": sh(["kubectl", "--context", base.CTX, "get", "node", "-o",
                          "jsonpath={.items[0].status.nodeInfo.kubeletVersion} {.items[0].status.nodeInfo.containerRuntimeVersion}"]).stdout,
               "runsc": sh(["docker", "exec", node, "/bin/runsc", "--version"], check=False).stdout.strip().splitlines()[:2],
               "rounds": ROUNDS, "reps_per_pod": REPS, "pod_limits": "cpu 1, memory 768Mi (requests = limits)"}
        for rnd in range(ROUNDS):
            order = ("runc", "gvisor") if rnd % 2 == 0 else ("gvisor", "runc")
            for rt in order:
                ph, wall, logs = run_pod(f"bench-{rt}-{rnd}", rt, ["python3", "-c", BENCH])
                line = next((l for l in logs.splitlines() if l.startswith("BENCH ")), None)
                if ph != "Succeeded" or not line:
                    print(f"round {rnd} {rt}: {ph}\n{logs[-1500:]}", flush=True)
                    continue
                d = json.loads(line[6:])
                kernels[rt] = d["kernel"]
                for w, v in d["results"].items():
                    samples[rt][w] += v
                print(f"[{round(time.time() - base.T0)}s] round {rnd} {rt} done ({wall}s)", flush=True)
            for rt in order:
                ph, wall, _ = run_pod(f"life-{rt}-{rnd}", rt, ["/bin/true"], timeout=120)
                if ph == "Succeeded":
                    samples[rt]["pod_lifecycle"].append(wall)
    finally:
        if not keep:
            sh(["k3d", "cluster", "delete", base.CLUSTER], check=False)
    table = {}
    for w in UNITS:
        r, g = samples["runc"][w], samples["gvisor"][w]
        if r and g:
            mr, mg = statistics.median(r), statistics.median(g)
            table[w] = {"what": UNITS[w], "n": [len(r), len(g)], "runc_median_s": round(mr, 4),
                        "gvisor_median_s": round(mg, 4), "ratio": round(mg / mr, 2) if mr else None}
    out = {"date": datetime.date.today().isoformat(), "env": env, "kernels": kernels,
           "seconds": round(time.time() - base.T0, 1), "table": table, "samples": samples}
    path = os.path.join(ROOT, "out", f"bench-runtime-{out['date']}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"{'workload':16} {'n':>7} {'runc s':>9} {'gvisor s':>9} {'x':>6}")
    for w, v in table.items():
        print(f"{w:16} {str(v['n']):>7} {v['runc_median_s']:>9} {v['gvisor_median_s']:>9} {v['ratio']:>6}")
    print(f"kernels {kernels}  -> {path}")
    return 0 if len(table) == len(UNITS) else 1


if __name__ == "__main__":
    sys.exit(main())
