#!/usr/bin/env python3
"""Turn one tenants file into a compose file: a network and a work volume per agent, a gateway per tenant.

  python3 tenants/render.py tenants/example.json out/tenants            # writes compose.json and callers-<tenant>.json
  python3 tenants/render.py tenants/example.json out/tenants-flat --flat   # the control: everything shared

Networks are never joined by hand. Every agent gets a /28 of its own holding two addresses: the
gateway (.2) and itself (.3). The gateway tells agents apart by which of its own addresses a request
came in on, so those addresses are fixed here and written into its policy file.

--flat puts the same agents on one network with one volume, one gateway and one policy that is the sum
of all of them. It exists only so the tests can show their attacks work when nothing is split.
"""
import argparse
import ipaddress
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARDENED = {"read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "pids_limit": 128, "mem_limit": "256m"}
NAME = re.compile(r"[a-z][a-z0-9]{0,15}")


def network(net, host_too=True):
    """No way out, and no address for the Docker host either: `internal` alone leaves the host reachable at .1 (spec 017)."""
    return {"internal": True, "ipam": {"config": [{"subnet": str(net)}]},
            **({"driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}} if host_too else {})}


def checked(doc):
    seen = set()
    for t, tenant in doc["tenants"].items():
        for a, agent in tenant["agents"].items():
            if not NAME.fullmatch(t) or not NAME.fullmatch(a):
                raise SystemExit(f"{t}/{a}: names are lower-case letters and digits, 16 at most")
            if a in seen:
                raise SystemExit(f"{a}: agent names must differ across tenants")
            seen.add(a)
            missing = set(agent) ^ {"allow", "models", "keys", "max_tokens"}
            if missing:
                raise SystemExit(f"{a}: missing or unknown fields: {', '.join(sorted(missing))}")
            if set(agent["keys"]) - set(agent["allow"]):
                raise SystemExit(f"{a}: a key is bound to a destination it may not reach")
    return doc


def agent_service(image_dir, networks, work, team, model, no_proxy="egress"):
    return {**HARDENED, "build": image_dir, "user": "10001:10001", "networks": networks, "ipc": "none",
            "tmpfs": ["/tmp:size=16m,mode=1777", "/dev/mqueue:ro,size=4k"],
            "volumes": [f"{work}:/work", f"{team}:/team:ro"],
            "environment": {"LLM_BASE_URL": "http://egress:8080/llm", "LLM_API_KEY": "dummy-not-a-secret", "LLM_MODEL": model, "LLM_TIMEOUT": "180",
                            "HTTP_PROXY": "http://egress:8080", "HTTPS_PROXY": "http://egress:8080", "http_proxy": "http://egress:8080",
                            "https_proxy": "http://egress:8080", "NO_PROXY": no_proxy, "no_proxy": no_proxy, "MAX_TURNS": "80",
                            "PREFLIGHT_PROBES": "1.1.1.1:443,example.com:443,mock-llm:9000"}}


def gateway(networks, llm_key, tool_keys, env, extra):
    return {**HARDENED, "build": os.path.join(ROOT, "egress"), "networks": networks, "secrets": [llm_key, *tool_keys],
            "environment": {"UPSTREAM_LLM": "http://mock-llm:9000", "LLM_KEY_FILE": f"/run/secrets/{llm_key}", "UPSTREAM_TIMEOUT": "180", **env}, **extra}


def render(doc, out, flat=False):
    """Returns (compose document, {file name: policy document})."""
    subnets = ipaddress.ip_network(doc["pool"]).subnets(new_prefix=28)
    services, networks, volumes, secrets, policies, where = {}, {}, {}, set(), {}, {}
    everyone = [(t, a, spec) for t, tenant in doc["tenants"].items() for a, spec in tenant["agents"].items()]
    if flat:
        net = next(subnets)
        networks |= {"shared": network(net, host_too=False), "out": {}}
        volumes |= {"work": {}, "team": {}}
        keys = {d: k for _, _, s in everyone for d, k in s["keys"].items()}
        first = "llm_key_" + next(iter(doc["tenants"]))
        services["egress"] = gateway({"shared": {"ipv4_address": str(net[2])}, "out": {}}, first, sorted(set(keys.values())),
                                     {"ALLOW_HOSTS": ",".join(sorted({h for _, _, s in everyone for h in s["allow"]})),
                                      "KEY_MAP": ",".join(f"{d}={k}" for d, k in keys.items())}, {"tmpfs": ["/audit:size=4m,mode=1777"]})
        secrets |= {first, *keys.values()}
        for i, (t, a, spec) in enumerate(everyone):
            services[a] = agent_service(os.path.join(ROOT, "agent"), {"shared": {"ipv4_address": str(net[3 + i])}}, "work", "team", spec["models"][0])
            where[a] = {"tenant": t, "agent_ip": str(net[3 + i]), "gateway_ip": str(net[2]), "host_ip": str(net[1]), "gateway": "egress"}
    else:
        for t, tenant in doc["tenants"].items():
            callers, on, keys = [], {f"out-{t}": {}}, set()
            networks[f"out-{t}"], volumes[f"team-{t}"], volumes[f"audit-{t}"] = {}, {}, {}
            for a, spec in tenant["agents"].items():
                net = next(subnets)
                networks[a], volumes[f"work-{a}"] = network(net), {}
                on[a] = {"ipv4_address": str(net[2]), "aliases": ["egress"]}
                keys |= set(spec["keys"].values())
                callers.append({"agent": a, "listen": str(net[2]), "net": str(net), **spec})
                services[a] = agent_service(os.path.join(ROOT, "agent"), {a: {"ipv4_address": str(net[3])}}, f"work-{a}", f"team-{t}", spec["models"][0])
                where[a] = {"tenant": t, "agent_ip": str(net[3]), "gateway_ip": str(net[2]), "host_ip": str(net[1]), "gateway": f"egress-{t}"}
            policies[f"callers-{t}.json"] = {"tenant": t, "callers": callers}
            services[f"egress-{t}"] = gateway(on, f"llm_key_{t}", sorted(keys), {"CALLERS_FILE": "/policy/callers.json"},
                                              {"volumes": [f"{os.path.join(out, f'callers-{t}.json')}:/policy/callers.json:ro", f"audit-{t}:/audit"]})
            secrets |= {f"llm_key_{t}", *keys}
    compose = {"name": "agent-sandbox-tenants" + ("-flat" if flat else ""), "networks": networks, "volumes": volumes,
               "secrets": {k: {"file": os.path.join(ROOT, "secrets", k)} for k in sorted(secrets)}, "services": services}
    return compose, policies, where


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tenants")
    ap.add_argument("out")
    ap.add_argument("--flat", action="store_true")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    with open(a.tenants, encoding="utf-8") as f:
        compose, policies, where = render(checked(json.load(f)), out, a.flat)
    for name, doc in {"compose.json": compose, "where.json": where, **policies}.items():
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
    print(f"{len(where)} agents, {len(compose['networks'])} networks, {len(compose['volumes'])} volumes → {out}/compose.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
