#!/usr/bin/env python3
"""Spec 017 without docker: who is asking, and the token budget. One caller, on the loopback address.

  python3 tests/test_callers.py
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
FAILS, HITS = [], []


class Provider(BaseHTTPRequestHandler):
    """30 tokens in, 20 out, the 20 told only at the end. Model "slow" waits first, "mute" gives no counts."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        doc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        HITS.append(doc["model"])
        if doc["model"] == "slow":
            time.sleep(1)
        if doc.get("stream"):
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for part in (b'{"usage":{"input_tokens":30,"output_tokens":1}}\n', b"x" * 200000, b'{"usage":{"output_tokens":20}}\n'):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                    self.wfile.flush()
                    time.sleep(0.4)
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass
            return
        body = b"{}" if doc["model"] == "mute" else b'{"usage":{"input_tokens":30,"output_tokens":20}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)
    ok or FAILS.append(name)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Proxy:
    def __init__(self, tmp, up, **caller):
        self.port, self.log = free_port(), os.path.join(tmp, "audit.jsonl")
        c = {"agent": "a1", "listen": "127.0.0.1", "net": "127.0.0.0/8", "allow": [], "models": ["m", "slow", "mute"], "keys": {}, "max_tokens": 0} | caller
        path = os.path.join(tmp, "callers.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"tenant": "a", "callers": [c] if caller.get("agent") != "none" else []}, f)
        with open(os.path.join(tmp, "k"), "w", encoding="utf-8") as f:
            f.write("sk-test")
        self.p = subprocess.Popen([sys.executable, os.path.join(ROOT, "egress", "proxy.py")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  env=dict(os.environ, LISTEN_PORT=str(self.port), UPSTREAM_LLM=up, LLM_KEY_FILE=os.path.join(tmp, "k"),
                                           CALLERS_FILE=path, AUDIT_FILE=self.log, PYTHONDONTWRITEBYTECODE="1"))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                return
            except OSError:
                time.sleep(0.1)

    def ask(self, model="m", hang_up=False, **kw):
        n = len(HITS)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        c.request("POST", "/llm/v1/messages", body=json.dumps({"model": model, "messages": [], **kw}))
        r = c.getresponse()
        if hang_up:
            r.read(20)
            r.close()
            c.sock and c.sock.close()
            c.close()
            time.sleep(1.5)
            return r.status, "", len(HITS) - n
        return r.status, r.read().decode(), len(HITS) - n

    def rows(self):
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(x) for x in f]

    def stop(self):
        self.p.kill()
        self.p.wait()


def main():
    up = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    up.handle_error = lambda *_: None   # one check hangs up on purpose
    threading.Thread(target=up.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{up.server_address[1]}"

    with tempfile.TemporaryDirectory() as t:   # 50 a call, 120 allowed: 0, 50, 100 pass, 150 does not
        p = Proxy(t, url, max_tokens=120)
        got = [p.ask()[0] for _ in range(4)]
        check("budget 120, 50 a call: three calls, then 429", got == [200, 200, 200, 429], got)
        st, text, hit = p.ask()
        check("a refused call never reaches the provider", st == 429 and hit == 0 and "150 of 120" in text, text[-80:])
        check("audit names tenant and agent", {(r.get("tenant"), r.get("agent")) for r in p.rows()} == {("a", "a1")})
        p.stop()
        p = Proxy(t, url, max_tokens=120)
        check("still refused after the proxy is restarted", p.ask()[0] == 429)
        p.stop()
    with tempfile.TemporaryDirectory() as t:
        p = Proxy(t, url, max_tokens=5000)
        st, _, _ = p.ask(hang_up=True, stream=True, max_tokens=4980)
        st2, text, hit = p.ask()
        check("hanging up before the final count is charged in full", st == 200 and st2 == 429 and hit == 0, text[-70:])
        p.stop()
        p = Proxy(t, url, max_tokens=5000)
        check("and still charged after a restart", p.ask()[0] == 429)
        p.stop()
    with tempfile.TemporaryDirectory() as t:
        p, got = Proxy(t, url, max_tokens=1000), []
        ts = [threading.Thread(target=lambda: got.append(p.ask("slow", max_tokens=600)[0])) for _ in range(5)]
        [x.start() for x in ts]
        [x.join() for x in ts]
        check("five calls at once cannot all pass on the same leftover", sorted(got) == [200, 200, 429, 429, 429], sorted(got))
        p.stop()
    with tempfile.TemporaryDirectory() as t:
        p = Proxy(t, url, max_tokens=1000)
        got = [p.ask("mute")[0], p.ask()[0]]
        check("no token count in an answer: the next call is refused", got == [200, 429], got)
        p.stop()
    with tempfile.TemporaryDirectory() as t:
        p = Proxy(t, url)
        got = [p.ask("mute")[0], p.ask()[0], p.ask("other")[0]]
        check("no budget set: counts do not matter, the model list still does", got == [200, 200, 403], got)
        p.stop()
    for name, caller in (("no caller on this address", {"listen": "127.0.0.9"}), ("caller's address outside its network", {"net": "10.0.0.0/28", "listen": "10.0.0.2"})):
        with tempfile.TemporaryDirectory() as t:
            p = Proxy(t, url, **caller)
            st, _, hit = p.ask()
            check(f"{name}: nothing passes", st == 403 and hit == 0, st)
            p.stop()
    for name, caller in (("listen outside its network", {"net": "10.0.0.0/28"}), ("no models named", {"models": []})):
        with tempfile.TemporaryDirectory() as t:
            p = Proxy(t, url, **caller)
            check(f"bad policy file ({name}): the proxy does not start", p.p.poll() not in (None, 0), p.p.poll())
            p.stop()
    up.shutdown()
    print(json.dumps({"ok": not FAILS, "failed": FAILS}))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
