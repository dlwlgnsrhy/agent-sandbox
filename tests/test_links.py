#!/usr/bin/env python3
"""Spec 018 without a harness: the gateway's rules for handing work on, with made-up agents on loopback addresses.

  python3 tests/test_links.py        # needs Linux (127.0.x.y); elsewhere it runs itself in a container without a network

A made-up agent does what the text says: a JSON list of steps, each an ask, a look at the list, a model call or a wait,
made from its own address. So one request from outside can play out a whole line of agents.
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS, SEEN, LATE = [], [], []
PORT, LLM = 18080, 19000


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{str(detail)[:260]}]" if detail != "" else ""), flush=True)
    ok or FAILS.append(name)


def addr(n, host):
    return f"127.0.{n}.{host}"


class Gateway:
    def __init__(self, tmp, agents, **env):
        """agents: {name: {"asks": {...}, "card": True, "max_tokens": n}}"""
        self.n = {a: i + 1 for i, a in enumerate(agents)}
        self.log = os.path.join(tmp, "audit.jsonl")
        callers = []
        for a, s in agents.items():
            c = {"agent": a, "listen": addr(self.n[a], 2), "net": addr(self.n[a], 0) + "/28", "allow": [], "models": ["m"], "keys": {},
                 "max_tokens": s.get("max_tokens", 0), "asks": s.get("asks", {})}
            if s.get("card"):
                c["card"] = {"about": f"{a} does {a}-things", "at": s.get("at", f"{addr(self.n[a], 3)}:7100")}
            callers.append(c)
        for name, doc in (("callers.json", {"tenant": "a", "callers": callers}), ("k", "sk-test")):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(doc if isinstance(doc, str) else json.dumps(doc))
        self.env = dict(os.environ, LISTEN_PORT=str(PORT), UPSTREAM_LLM=f"http://127.0.0.1:{LLM}", LLM_KEY_FILE=os.path.join(tmp, "k"), PYTHONDONTWRITEBYTECODE="1",
                        CALLERS_FILE=os.path.join(tmp, "callers.json"), AUDIT_FILE=self.log, **{"ASK_WAKE": "1", **env})
        self.start()

    def start(self):
        self.p = subprocess.Popen([sys.executable, os.path.join(ROOT, "egress", "proxy.py")], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                return socket.create_connection(("127.0.0.1", PORT), 0.2).close()
            except OSError:
                if self.p.poll() is not None:
                    return None
                time.sleep(0.1)

    def stop(self):
        self.p.kill()
        self.p.wait()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stop()

    def call(self, me, method, path, body=None, headers=None):
        c = http.client.HTTPConnection(addr(self.n[me], 2), PORT, timeout=30, source_address=(addr(self.n[me], 3), 0))
        c.request(method, path, body=body, headers={"A2A-Version": "1.0", **(headers or {})})
        r = c.getresponse()
        text = r.read().decode()
        c.close()
        return r.status, text

    def ask(self, me, to, steps, headers=None, **msg):
        m = {"messageId": "1", "role": "ROLE_USER", "parts": [{"text": json.dumps(steps)}], "metadata": {"from": "a5"}, **msg}
        st, text = self.call(me, "POST", f"/agents/{to}", json.dumps({"jsonrpc": "2.0", "id": 7, "method": "SendMessage", "params": {"message": m}}), headers)
        doc = json.loads(text)
        return st, json.loads(doc["result"]["message"]["parts"][0]["text"]) if "result" in doc else doc

    def names(self, me):
        return [c["name"] for c in json.loads(self.call(me, "GET", "/agents")[1])["agents"]]

    def llm(self, me):
        return self.call(me, "POST", "/llm/v1/messages", json.dumps({"model": "m", "messages": []}))

    def do(self, me, steps):
        out = []
        for s in steps:
            if "ask" in s:
                out.append(self.ask(me, s["ask"], s.get("steps", [])))
            elif "list" in s:
                out.append(self.names(me))
            elif "llm" in s:
                out.append(self.llm(me)[0])
            elif "wait" in s:
                time.sleep(s["wait"])
        return out

    def rows(self, kind):
        with open(self.log, encoding="utf-8") as f:
            return [r for r in map(json.loads, f) if r["kind"] == kind]

    def serve(self, a):
        """One made-up agent that takes in work. Like serve.py it answers with the connection closing behind it."""
        gw = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                m = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["params"]["message"]
                SEEN.append((a, m["metadata"]["from"]))
                steps = json.loads(m["parts"][0]["text"])
                got = gw.do(a, [s for s in steps if "after" not in s])
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"message": {"messageId": "2", "role": "ROLE_AGENT", "parts": [{"text": json.dumps(got)}]}}})
                for s in steps:
                    body = "x" * s["huge"] if "huge" in s else "{}" if "mute" in s else body
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body.encode())
                self.wfile.flush()
                late = [s["after"] for s in steps if "after" in s]
                if late:
                    time.sleep(1)
                    LATE.append(gw.do(a, late[0]))
                self.close_connection = True
        s = ThreadingHTTPServer((addr(self.n[a], 3), 7100), H)
        s.handle_error = lambda *_: None
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = b'{"usage":{"input_tokens":30,"output_tokens":20}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


TEAM = {"a1": {"asks": {"a2": ["a1"]}, "max_tokens": 100}, "a5": {"asks": {"a2": ["a5"], "a3": ["a5"]}},
        "a2": {"card": True, "asks": {"a3": ["a1"], "a4": ["a5"]}}, "a3": {"card": True, "asks": {"a2": ["a1"]}}, "a4": {"card": True}}


def team(tmp, **env):
    g = Gateway(tmp, TEAM, **env)
    g.servers = [g.serve(a) for a in ("a2", "a3", "a4")]
    return g


def close(g):
    for s in g.servers:
        s.shutdown()
        s.server_close()


def finding_and_asking(g):
    st, text = g.call("a1", "GET", "/agents")
    c = json.loads(text)["agents"]
    need = {"name", "description", "version", "capabilities", "supportedInterfaces", "defaultInputModes", "defaultOutputModes", "skills"}
    check("a1 is shown a2 and nobody else, as an A2A agent card", [x["name"] for x in c] == ["a2"] and need <= set(c[0]), [x["name"] for x in c])
    check("the card is also at its well-known address", json.loads(g.call("a1", "GET", "/agents/a2/.well-known/agent-card.json")[1]) == c[0])
    st, got = g.ask("a1", "a2", [])
    check("a1 asks a2 and gets its answer", st == 200 and got == [], (st, got))
    check("a2 is told who asked by the gateway, not by the message", SEEN[-1] == ("a2", "a1"), SEEN[-1])
    replies = {n: g.call("a1", "POST", f"/agents/{n}", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {
        "message": {"messageId": "1", "role": "ROLE_USER", "parts": [{"text": "[]"}]}}})) for n in ("a3", "a4", "a5", "a1", "nobody")}
    check("an agent it may not ask and a name that does not exist get the same words", len(set(replies.values())) == 1 and replies["a3"][0] == 404, set(replies.values()))
    cards = {g.call("a1", "GET", f"/agents/{n}/.well-known/agent-card.json") for n in ("a3", "a4", "nobody")}
    check("the same when it asks for their cards", len(cards) == 1 and next(iter(cards))[0] == 404, cards)
    forged = g.ask("a1", "a3", [], {"X-Agent": "a5", "X-Forwarded-For": addr(g.n["a5"], 3), "From": "a5"})
    check("headers naming somebody else change nothing", forged[0] == 404, forged[0])


def whose_work(g):
    before = len(g.rows("ask"))
    st, got = g.ask("a1", "a2", [{"list": 1}, {"ask": "a3", "steps": [{"list": 1}, {"ask": "a2"}]}, {"ask": "a4"}])
    check("a1 > a2 > a3: the work is handed on and comes back", st == 200 and got[1][0] == 200, got)
    check("working for a1, a2 is shown a3 only", got[0] == ["a3"], got[0])
    check("a3 asking a2 back is a loop and refused", got[1][1][1][0] == 409, got[1][1][1])
    check("a1 cannot get at a4 by way of a2", got[2][0] == 404 and got[2][1]["error"]["message"] == "no such agent", got[2])
    why = [r["why"] for r in g.rows("ask")[before:] if r["decision"] == "deny"]
    check("the audit log says why, the agents are not told", why == ["loop: a1 > a2 > a3 > a2", "not for work that a1 started"], why)
    st, got = g.ask("a5", "a2", [{"list": 1}, {"ask": "a4"}, {"ask": "a3"}])
    check("the same a2 may ask a4 when the work is a5's", got[0] == ["a4"] and got[1][0] == 200 and got[2][0] == 404, got)
    check("an agent that takes in work can ask nobody when it has none", g.names("a2") == [] and g.ask("a2", "a3", [])[0] == 404)


def one_at_a_time(g):
    out = []
    ts = [threading.Thread(target=lambda m=m: out.append((m, g.ask(m, "a2", [{"wait": 1}])[0]))) for m in ("a1", "a5")]
    for t in ts:
        t.start()
        time.sleep(0.2)
    [t.join() for t in ts]
    check("a2 takes one piece of work at a time, the other asker is told it is busy", sorted(out) == [("a1", 200), ("a5", 503)], out)
    t0 = time.time()
    st, _ = g.ask("a1", "a2", [{"after": [{"list": 1}]}])
    took = time.time() - t0
    while not LATE and time.time() - t0 < 5:
        time.sleep(0.1)
    check("what a2 does after its answer, before it is gone, still counts as a1's work", st == 200 and took > 0.9 and LATE == [[["a3"]]], (round(took, 1), LATE))


def bad_input(g):
    msg = {"messageId": "1", "role": "ROLE_USER", "parts": [{"text": "[]"}]}
    rpc = lambda m="SendMessage", msg=msg: json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": {"message": msg}})
    n = len(SEEN)
    got = [g.call("a1", "POST", "/agents/a2", rpc(), {"A2A-Version": v})[0] for v in ("", "0.3")]
    got += [g.call("a1", "POST", "/agents/a2", b)[0] for b in (rpc("GetTask"), rpc(msg={**msg, "parts": [{"url": "http://a4:7100/"}]}), rpc(msg={**msg, "parts": []}),
                                                               rpc(msg={**msg, "role": "ROLE_AGENT"}), "[]", "", "{" * 5000)]
    got.append(g.call("a1", "POST", "/agents/a2", rpc(msg={**msg, "parts": [{"text": "x" * 70000}]}))[0])
    got += [g.call("a1", *x)[0] for x in (("GET", "/agents/a2"), ("POST", "/agents/a2/.."), ("DELETE", "/agents/a2"), ("POST", "/agents"))]
    check("other versions, methods, links, odd shapes and long texts never reach a2", got == [400] * 9 + [413] + [403] * 4 and len(SEEN) == n, got)
    st = [g.ask("a1", "a2", [x])[0] for x in ({"huge": 300000}, {"mute": 1})]
    check("a too long answer and one without a message are not passed on", st == [502, 502], st)
    check("and a2 can be asked again afterwards", g.ask("a1", "a2", [])[0] == 200)
    with open(g.log, encoding="utf-8") as f:
        check("no text of any message in the audit log", "xxxx" not in f.read())


def main():
    if sys.platform != "linux":
        return subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{ROOT}:/r:ro", "-w", "/r", "-e", "PYTHONDONTWRITEBYTECODE=1", "python:3.12-slim",
                               "python3", "tests/test_links.py"]).returncode
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", LLM), Provider).serve_forever, daemon=True).start()
    for part in (finding_and_asking, whose_work, one_at_a_time, bad_input):
        with tempfile.TemporaryDirectory() as t, team(t) as g:
            part(g)
            close(g)
    with tempfile.TemporaryDirectory() as t, team(t, ASK_TIMEOUT="1", ASK_WAKE="0.3") as g:
        t0 = time.time()
        first = g.ask("a1", "a2", [{"wait": 3}])[0]
        took, second = time.time() - t0, g.ask("a5", "a2", [])[0]
        time.sleep(2.5)
        check("a slow a2: the asker stops waiting, a2 stays taken until it is gone", (first, second, g.ask("a5", "a2", [])[0]) == (504, 503, 200) and took < 2, (first, second, round(took, 1)))
        close(g)
        check("nobody at a2's address: said so after a short wait", g.ask("a5", "a2", [])[0] == 502)
    with tempfile.TemporaryDirectory() as t, team(t) as g:   # 50 a call, a1 may use 100
        got = g.ask("a1", "a2", [{"llm": 1}, {"ask": "a3", "steps": [{"llm": 1}]}, {"llm": 1}])[1]
        check("what a2 and a3 use for a1 is taken from a1's budget too", [got[0], got[1][1][0], got[2]] == [200, 200, 429], got)
        row = [r for r in g.rows("llm") if r["decision"] == "deny"][-1]
        check("the refusal names whose budget it was", row["agent"] == "a2" and row["for"] == "a1" and "a1, whose work this is" in row["why"], row["why"])
        check("a2 can still work for a5", g.ask("a5", "a2", [{"llm": 1}])[1] == [200])
        g.stop()
        g.start()
        check("after a restart a1's budget is still used up", g.llm("a1")[0] == 429 and g.ask("a1", "a2", [{"llm": 1}])[1] == [429] and g.ask("a5", "a2", [{"llm": 1}])[1] == [200])
        close(g)
    row = {f"c{i}": {"card": i > 1, "asks": {f"c{i + 1}": ["c1"]} if i < 6 else {}} for i in range(1, 7)}
    with tempfile.TemporaryDirectory() as t, Gateway(t, row) as g:
        g.servers = [g.serve(a) for a in row if a != "c1"]
        got = g.ask("c1", "c2", [{"ask": "c3", "steps": [{"ask": "c4", "steps": [{"ask": "c5"}]}]}])[1]
        check("handed on three times at most", got[0][0] == 200 and got[0][1][0][0] == 200 and got[0][1][0][1][0][0] == 409, got)
        close(g)
    for name, bad in (("asks an agent that takes in no work", {"a1": {"asks": {"a5": ["a1"]}}, "a5": {}}), ("asks a name that is not there", {"a1": {"asks": {"zz": ["a1"]}}}),
                      ("for somebody who is not there", {"a1": {"asks": {"a2": ["zz"]}}, "a2": {"card": True}}), ("for an agent that takes in work itself", {"a2": {"card": True, "asks": {"a3": ["a2"]}}, "a3": {"card": True}}), ("card outside its network", {"a2": {"card": True, "at": "10.0.0.1:80"}})):
        with tempfile.TemporaryDirectory() as t, Gateway(t, bad) as g:
            check(f"bad policy file ({name}): the gateway does not start", g.p.poll() not in (None, 0), g.p.poll())
    print(json.dumps({"ok": not FAILS, "failed": FAILS}))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
