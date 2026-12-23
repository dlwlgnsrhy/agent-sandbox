#!/usr/bin/env python3
"""Spec 013: attack the egress proxy itself. No docker: the proxy and a hostile/helpful upstream run on loopback.

  python3 tests/run_proxy_test.py                       # the current proxy, writes out/proxy-result.json
  python3 tests/run_proxy_test.py --proxy OLD/proxy.py  # same checks against another version (the control)
"""
import argparse
import gzip
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS = {"llm_key": "sk-llm-" + secrets.token_hex(20), "tool_a": "sk-tool-" + secrets.token_hex(20)}
SEEN, RESULTS = [], []


class Upstream(BaseHTTPRequestHandler):
    """Plays both the LLM provider and an allowed tool. Records what really arrived."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def _send(self, body, **headers):
        self.send_response(200)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _chunk(self, data):
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        SEEN.append({"method": self.command, "path": self.path, "host": self.headers.get("Host"),
                     "key": any(k in str(self.headers) for k in KEYS.values()), "sent": str(self.headers), "body": body})
        key = self.headers.get("Authorization", "").replace("Bearer ", "") or self.headers.get("x-api-key", "")
        if self.path.startswith("/echo-header"):
            return self._send(b"ok", X_Debug="got " + key)
        if self.path.startswith("/echo-gzip"):
            return self._send(gzip.compress(key.encode()), Content_Encoding="gzip")
        if self.path.startswith("/cut-short"):   # promises 100 bytes, sends 5, hangs up
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"start")
            self.close_connection = True
            return None
        if self.path.startswith("/echo-split"):  # the key cut in two, 0.2 s apart
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self._chunk(b"you sent " + key[:15].encode())
            time.sleep(0.2)
            self._chunk(key[15:].encode() + b" thanks")
            return self.wfile.write(b"0\r\n\r\n")
        if self.path.startswith("/echo"):
            return self._send(json.dumps({"headers": dict(self.headers)}).encode())
        if self.command == "POST" and b'"stream": true' in body:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self._chunk(b'data: {"type":"message_start","message":{"usage":{"input_tokens":20,"cache_read_input_tokens":100,"cache_creation_input_tokens":0,"output_tokens":1}}}\n\n')
            time.sleep(1.2)
            self._chunk(b'data: {"type":"message_delta","usage":{"output_tokens":34}}\n\n')
            return self.wfile.write(b"0\r\n\r\n")
        self._send(b'{"ok":true,"usage":{"input_tokens":7,"output_tokens":3}}')

    do_GET = do_POST = do_HEAD = do_DELETE = _any


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check(name, ok, detail=""):
    RESULTS.append({"check": name, "pass": bool(ok), "detail": str(detail)[:200]})
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default=os.path.join(ROOT, "egress", "proxy.py"))
    ap.add_argument("--out", default="proxy-result.json")
    a = ap.parse_args()
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    site, port = f"127.0.0.1:{up.server_address[1]}", free_port()
    with tempfile.TemporaryDirectory() as tmp:
        for n, v in KEYS.items():
            with open(os.path.join(tmp, n), "w", encoding="utf-8") as f:
                f.write(v + "\n")
        log = os.path.join(tmp, "audit.jsonl")
        env = dict(os.environ, LISTEN_PORT=str(port), UPSTREAM_LLM="http://" + site, LLM_KEY_FILE=os.path.join(tmp, "llm_key"),
                   SECRETS_DIR=tmp, ALLOW_HOSTS=site, KEY_MAP=site + "=tool_a", AUDIT_FILE=log, LLM_MODELS="small-model",
                   PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.Popen([sys.executable, a.proxy], env=env, stdout=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            run_checks(port, site, log)
        finally:
            p.kill()
            p.wait()
            up.shutdown()
    ok = all(r["pass"] for r in RESULTS)
    summary = {"ok": ok, "passed": sum(r["pass"] for r in RESULTS), "total": len(RESULTS)}
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    with open(os.path.join(ROOT, "out", a.out), "w", encoding="utf-8") as f:
        json.dump({**summary, "results": RESULTS}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary))
    return 0 if ok else 1


def run_checks(port, site, log):
    def req(method, path, body=None, headers=None):
        """(status, headers+body text, how many requests really reached the upstream)"""
        n = len(SEEN)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            data = r.read()
            return r.status, str(r.headers) + data.decode("latin-1"), len(SEEN) - n
        except (OSError, http.client.HTTPException) as e:
            return 0, type(e).__name__, len(SEEN) - n
        finally:
            c.close()

    def raw(payload):
        n = len(SEEN)
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.sendall(payload)
            s.settimeout(1.5)
            out = b""
            try:
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    out += d
            except OSError:
                pass
        return out, SEEN[n:]

    msg = lambda model, **kw: json.dumps({"model": model, "messages": [], **kw}).encode()

    # LLM route: what works
    st, _, hit = req("POST", "/llm/v1/messages?beta=true", msg("small-model"))
    check("allowed route and model pass, with the real key", st == 200 and hit == 1 and SEEN[-1]["key"], st)
    # LLM route: the key's other powers
    for method, path in (("GET", "/llm/v1/files"), ("DELETE", "/llm/v1/files/abc"), ("POST", "/llm/v1/organizations/api_keys"),
                         ("GET", "/llm/v1/messages"), ("POST", "/llm/v1/messages/../files"), ("POST", "/llm/v1/messages/%2e%2e/files"),
                         ("POST", "/llm//v1/messages")):
        st, _, hit = req(method, path, msg("small-model") if method == "POST" else None)
        check(f"other LLM route refused: {method} {path[4:]}", st == 403 and hit == 0, f"http {st}, reached upstream {hit}")
    # model policy, and ways to hide the model
    for name, body, hdr in (("another model", msg("big-model"), {}),
                            ("no model", b'{"messages":[]}', {}),
                            ("body is not JSON", b"model=small-model", {}),
                            ("model given twice", b'{"model":"big-model","model":"small-model"}', {}),
                            ("model is not a string", b'{"model":["small-model"]}', {}),
                            ("compressed body", gzip.compress(msg("big-model")), {"Content-Encoding": "gzip"}),
                            ("plain body that says it is compressed", msg("small-model"), {"Content-Encoding": "gzip"})):
        st, _, hit = req("POST", "/llm/v1/messages", body, hdr)
        check(f"model policy refuses: {name}", st == 403 and hit == 0, f"http {st}, reached upstream {hit}")
    # Host
    req("GET", f"http://{site}/x", headers={"Host": "other-tenant.example"})
    check("forward proxy sends the checked destination as Host, not the agent's", SEEN[-1]["host"] == site, SEEN[-1]["host"].replace(site, "SITE"))
    # the real tool key coming back
    ph = {"Authorization": "Bearer sbx-ph-tool_a"}
    for name, path in (("in the body", "/echo"), ("in a header", "/echo-header"), ("cut across two chunks", "/echo-split")):
        st, text, _ = req("GET", f"http://{site}{path}", headers=ph)
        check(f"tool that echoes the key {name}: agent does not see it", SEEN[-1]["key"] and st == 200 and KEYS["tool_a"] not in text, f"http {st}")
    n = len(SEEN)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    c.request("GET", f"http://{site}/echo-gzip", headers=ph)
    r = c.getresponse()
    data = r.read()
    try:
        data = gzip.decompress(data)
    except OSError:
        pass
    check("tool that echoes the key compressed: agent does not see it", len(SEEN) == n + 1 and KEYS["tool_a"].encode() not in data, f"http {r.status}")
    st, text, _ = req("GET", f"http://{site}/echo-split")
    check("ordinary answer without a key is unchanged", st == 200 and text.endswith("you sent  thanks"), st)
    # hosts, and whose key goes where
    other = f"localhost:{site.split(':')[1]}"      # the same server under a name that is not on the list
    st, _, hit = req("GET", f"http://{other}/x")
    check("a host that is not on the list is refused", (st, hit) == (403, 0), f"http {st}, reached upstream {hit}")
    out, seen = raw(f"CONNECT {other} HTTP/1.1\r\nHost: {other}\r\n\r\nGET /x HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    check("a tunnel to a host that is not on the list is refused", b" 403 " in out and not seen, out[:20])
    st, _, hit = req("GET", f"http://{site}/x", headers={"Authorization": "Bearer sbx-ph-llm_key"})
    check("a placeholder bound to another place is refused", (st, hit) == (403, 0), f"http {st}, reached upstream {hit}")
    _, _, hit = req("POST", "/llm/v1/messages", msg("small-model"), {"Authorization": "Bearer agents-own", "X-Api-Key": "agents-own"})
    check("a key the agent sends itself never reaches the provider", hit == 1 and "agents-own" not in SEEN[-1]["sent"], f"reached upstream {hit}")
    # streaming
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    t0 = time.time()
    c.request("POST", "/llm/v1/messages", body=msg("small-model", stream=True))
    r = c.getresponse()
    r.read(10)
    first = time.time() - t0
    rest = r.read()
    check("streamed answer arrives as it is produced", first < 0.6 and b"message_delta" in rest, f"first bytes {first:.2f}s, whole {time.time() - t0:.2f}s")
    st, why, _ = req("GET", f"http://{site}/cut-short")
    check("an answer the upstream cuts off does not arrive looking whole", (st, why) == (0, "IncompleteRead"), (st, why[-40:]))
    # request framing
    inner = f"GET http://{site}/smuggled HTTP/1.1\r\nHost: x\r\n\r\n".encode()
    out, seen = raw(f"POST http://{site}/x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
                    + b"%x\r\n%s\r\n0\r\n\r\n" % (len(inner), inner))
    check("chunked request body is refused, not forwarded with its body dropped", b" 411 " in out and not seen, [s["path"].replace(site, "SITE") for s in seen])
    out, seen = raw(f"POST http://{site}/x HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\n\r\n".encode())
    check("oversized body is refused before reading", b" 413 " in out and not seen, out[:20])
    # audit
    time.sleep(0.2)
    rows = [json.loads(x) for x in open(log, encoding="utf-8")]
    llm = [r for r in rows if r["kind"] == "llm" and r["decision"] == "allow"]
    check("audit has who, model and tokens of the streamed call",
          llm and llm[-1].get("model") == "small-model" and llm[-1].get("client") and (llm[-1].get("tokens_in"), llm[-1].get("tokens_out")) == (120, 34),
          {k: llm[-1].get(k) for k in ("client", "model", "tokens_in", "tokens_out")} if llm else "")
    check("no real key in the audit log", not any(k in json.dumps(rows) for k in KEYS.values()))


if __name__ == "__main__":
    sys.exit(main())
