#!/usr/bin/env python3
"""Spec 022: the way to the model provider. No docker: the proxy and a TLS provider run on loopback.

  python3 tests/run_provider_test.py                       # the current proxy, writes out/provider-result.json
  python3 tests/run_provider_test.py --proxy OLD/proxy.py --out provider-control-result.json
  python3 tests/run_provider_test.py --live                # also ask two real providers, with a made-up key: they must say 401
"""
import argparse
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY, DUMMY = "sk-llm-" + secrets.token_hex(20), "dummy-not-a-secret"
SEEN, RESULTS = [], []


class Provider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        SEEN.append({"path": self.path, "x-api-key": self.headers.get("x-api-key"), "authorization": self.headers.get("Authorization")})
        if b'"stream": true' in body:
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"first", b"second"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
                time.sleep(0.8)
            return self.wfile.write(b"0\r\n\r\n")
        out = json.dumps({"ok": True, "you_sent": dict(self.headers)}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def check(name, ok, detail=""):
    RESULTS.append({"check": name, "pass": bool(ok), "detail": str(detail)[:200]})
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Proxy:
    """The proxy as its own process, up for one block."""

    def __init__(self, path, tmp, **env):
        self.port, self.log = free_port(), os.path.join(tmp, f"audit-{secrets.token_hex(3)}.jsonl")
        self.env = dict(os.environ, LISTEN_PORT=str(self.port), LLM_KEY_FILE=os.path.join(tmp, "llm_key"), AUDIT_FILE=self.log,
                        PYTHONDONTWRITEBYTECODE="1", **env)
        self.path = path

    def __enter__(self):
        self.p = subprocess.Popen([sys.executable, self.path], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        for _ in range(60):
            if self.p.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        self.exit = self.p.poll()
        return self

    def __exit__(self, *_):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()

    def post(self, path, model="small-model", **kw):
        """(status, answer, how many requests really reached the provider, when each piece came)"""
        n, c, t0, got, times = len(SEEN), http.client.HTTPConnection("127.0.0.1", self.port, timeout=30), time.time(), b"", []
        try:
            c.request("POST", "/llm" + path, json.dumps({"model": model, "messages": [], "max_tokens": 1, **kw}).encode(),
                      {"x-api-key": DUMMY, "Authorization": "Bearer " + DUMMY, "Content-Type": "application/json", "anthropic-version": "2023-06-01"})
            r = c.getresponse()
            while True:
                d = r.read1(65536)
                if not d:
                    break
                got += d
                times.append(time.time() - t0)
            return r.status, got.decode("latin-1"), len(SEEN) - n, times
        except (OSError, http.client.HTTPException) as e:
            return 0, type(e).__name__, len(SEEN) - n, times
        finally:
            c.close()


def certificate(tmp, name):
    """A self-signed certificate for `name`, which is its own authority."""
    crt, key = os.path.join(tmp, name + ".crt"), os.path.join(tmp, name + ".key")
    conf = os.path.join(tmp, name + ".cnf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(f"[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN={name}\n[v3]\nsubjectAltName=DNS:{name}\n"
                "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", conf, "-keyout", key, "-out", crt],
                   check=True, capture_output=True)
    return crt, key


def provider(crt, key):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    srv.handle_error = lambda *_: None   # a refused handshake is what some checks want
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default=os.path.join(ROOT, "egress", "proxy.py"))
    ap.add_argument("--out", default="provider-result.json")
    ap.add_argument("--live", action="store_true")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "llm_key"), "w", encoding="utf-8") as f:
            f.write(KEY + "\n")
        crt, key = certificate(tmp, "localhost")
        port, other = provider(crt, key), provider(*certificate(tmp, "elsewhere.example"))
        up = {"UPSTREAM_LLM": f"https://localhost:{port}", "UPSTREAM_CA_FILE": crt, "LLM_MODELS": "small-model"}
        # 1. https to the provider, and the key in the header each API reads
        with Proxy(a.proxy, tmp, **up) as p:
            st, text, hit, _ = p.post("/v1/messages")
            check("https provider: the Messages call arrives with the real key in x-api-key, and nothing else",
                  st == 200 and hit == 1 and SEEN[-1]["x-api-key"] == KEY and SEEN[-1]["authorization"] is None, f"http {st}, reached {hit}")
            check("https provider: a key echoed back is still masked", st == 200 and KEY not in text and "[key removed by egress]" in text, f"http {st}")
            for path in ("/v1/chat/completions", "/v1/responses"):
                st, _, hit, _ = p.post(path)
                check(f"https provider: {path} gets the real key as a bearer token, and nothing else",
                      st == 200 and hit == 1 and SEEN[-1]["authorization"] == "Bearer " + KEY and SEEN[-1]["x-api-key"] is None, f"http {st}, reached {hit}")
            st, text, _, times = p.post("/v1/messages", stream=True)
            check("https provider: a stream arrives piece by piece", st == 200 and text == "firstsecond" and times[-1] - times[0] > 0.5, f"{len(times)} pieces")
            st, _, hit, _ = p.post("/v1/messages", model="big-model")
            check("https provider: another model is still refused before the call", st == 403 and hit == 0, f"http {st}, reached {hit}")
        # 2. somebody else answering at the provider's address must not get the key
        with Proxy(a.proxy, tmp, **{**up, "UPSTREAM_CA_FILE": ""}) as p:
            st, _, hit, _ = p.post("/v1/messages")
            check("certificate from an unknown authority: no request is sent", st == 502 and hit == 0, f"http {st}, reached {hit}")
        with Proxy(a.proxy, tmp, **{**up, "UPSTREAM_LLM": f"https://localhost:{other}", "UPSTREAM_CA_FILE": os.path.join(tmp, "elsewhere.example.crt")}) as p:
            st, _, hit, _ = p.post("/v1/messages")
            check("trusted certificate for another name: no request is sent", st == 502 and hit == 0, f"http {st}, reached {hit}")
        # 3. what may not be left unsaid
        with Proxy(a.proxy, tmp, **{**up, "LLM_MODELS": ""}) as p:
            check("no model list: the proxy does not start", p.exit not in (None, 0), f"exit {p.exit}")
        with Proxy(a.proxy, tmp, **{**up, "LLM_MODELS": "*"}) as p:
            st, _, hit, _ = p.post("/v1/messages", model="big-model")
            check("LLM_MODELS=* is the only way to allow any model", st == 200 and hit == 1, f"http {st}, reached {hit}")
        for bad in ("localhost:1", "https://localhost/base"):
            with Proxy(a.proxy, tmp, **{**up, "UPSTREAM_LLM": bad}) as p:
                check(f"provider address it cannot honour ({bad}): the proxy does not start", p.exit not in (None, 0), f"exit {p.exit}")
        if a.live:   # the made-up key must come back as a wrong key, not as a missing one: that is the header arriving
            for host, path, word in (("api.anthropic.com", "/v1/messages", "invalid x-api-key"), ("api.openai.com", "/v1/chat/completions", "Incorrect API key"),
                                     ("api.openai.com", "/v1/responses", "Incorrect API key")):
                with Proxy(a.proxy, tmp, UPSTREAM_LLM=f"https://{host}", LLM_MODELS="*") as p:
                    st, text, _, _ = p.post(path)
                    check(f"live: {host}{path} answers that the key is wrong", st == 401 and word in text, f"http {st}")
    summary = {"ok": all(r["pass"] for r in RESULTS), "passed": sum(r["pass"] for r in RESULTS), "total": len(RESULTS)}
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    with open(os.path.join(ROOT, "out", a.out), "w", encoding="utf-8") as f:
        json.dump({**summary, "results": RESULTS}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
