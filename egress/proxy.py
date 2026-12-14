#!/usr/bin/env python3
"""Egress gateway for a sandboxed agent. Standard library only.

The agent container sits on an internal network with no route out. This process is
the only thing attached to both that network and the outside one, so every byte the
agent sends out passes here. Two jobs:

1. LLM route  (/llm/...):  reverse proxy to UPSTREAM_LLM. Whatever key the agent sends
   is dropped and the real key, read from a secret file only this container mounts,
   is added. The agent never holds the real key.
2. Forward proxy (absolute-URI requests and CONNECT): only host:port pairs listed in
   ALLOW_HOSTS pass. Everything else gets 403 before any upstream connection is made.

Every decision is written as one JSON line to AUDIT_FILE and stdout. The key is never
logged.
"""
import http.client
import json
import os
import select
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))
UPSTREAM_LLM = os.environ.get("UPSTREAM_LLM", "http://mock-llm:9000")
KEY_FILE = os.environ.get("LLM_KEY_FILE", "/run/secrets/llm_key")
ALLOW = {h.strip().lower() for h in os.environ.get("ALLOW_HOSTS", "").split(",") if h.strip()}
AUDIT_FILE = os.environ.get("AUDIT_FILE", "/audit/egress.jsonl")
TIMEOUT = float(os.environ.get("UPSTREAM_TIMEOUT", "10"))

HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "te",
       "trailer", "transfer-encoding", "upgrade"}
CLIENT_KEY_HEADERS = {"x-api-key", "authorization"}
# spec 007: per-destination keys. The agent only ever holds a placeholder "sbx-ph-<name>".
# The proxy swaps it for the real key /run/secrets/<name> only when the request goes to the
# destination that key is bound to; a placeholder sent anywhere else is refused.
PLACEHOLDER = "sbx-ph-"
KEY_MAP = dict(pair.strip().lower().split("=", 1) for pair in os.environ.get("KEY_MAP", "").split(",") if "=" in pair)
SECRETS_DIR = os.environ.get("SECRETS_DIR", "/run/secrets")
_lock = threading.Lock()


def read_key():
    with open(KEY_FILE, encoding="utf-8") as f:
        return f.read().strip()


def audit(kind, decision, target, **extra):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind,
           "decision": decision, "target": target, **extra}
    line = json.dumps(rec, ensure_ascii=False)
    with _lock:
        print(line, flush=True)
        try:
            with open(AUDIT_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def placeholders(headers):
    """Names of placeholders found in header values."""
    found = []
    for v in headers.values():
        i = v.find(PLACEHOLDER)
        while i != -1:
            j = i + len(PLACEHOLDER)
            name = ""
            while j < len(v) and (v[j].isalnum() or v[j] in "_-"):
                name += v[j]
                j += 1
            found.append(name.lower())
            i = v.find(PLACEHOLDER, j)
    return found


def swap_keys(headers, target):
    """Return (headers with real keys, key names used) or raise PermissionError(reason)."""
    names = placeholders(headers)
    if not names:
        return headers, []
    bound = KEY_MAP.get(target.lower())
    wrong = [n for n in names if n != bound]
    if wrong:
        raise PermissionError(f"placeholder for {','.join(sorted(set(wrong)))} not bound to {target}")
    with open(os.path.join(SECRETS_DIR, bound), encoding="utf-8") as f:
        real = f.read().strip()
    return {k: v.replace(PLACEHOLDER + bound, real) for k, v in headers.items()}, [bound]


def allowed(host, port):
    return f"{host.lower()}:{port}" in ALLOW


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "egress"

    def log_message(self, *_):  # audit() is the log
        pass

    def _deny(self, kind, target, why):
        audit(kind, "deny", target, why=why)
        body = json.dumps({"error": "egress denied", "target": target, "why": why}).encode()
        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else None

    def _relay(self, conn, method, path, headers, body):
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        return resp.status

    # --- LLM route and forward proxy for plain HTTP ---
    def _handle(self):
        if self.path.startswith("/llm/"):
            return self._llm()
        if self.path.startswith("http://"):
            return self._forward()
        if self.path == "/healthz":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            return self.wfile.write(body)
        return self._deny("http", self.path, "not an LLM route or absolute URI")

    def _llm(self):
        up = urlsplit(UPSTREAM_LLM)
        path = self.path[len("/llm"):]
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP and k.lower() not in CLIENT_KEY_HEADERS and k.lower() != "host"}
        headers["x-api-key"] = read_key()
        headers["Host"] = up.netloc
        try:
            conn = http.client.HTTPConnection(up.hostname, up.port or 80, timeout=TIMEOUT)
            status = self._relay(conn, self.command, path, headers, self._body())
            audit("llm", "allow", f"{up.hostname}:{up.port or 80}", path=path, status=status,
                  client_key_dropped=any(h.lower() in CLIENT_KEY_HEADERS for h in self.headers.keys()))
        except OSError as e:
            audit("llm", "error", up.netloc, why=type(e).__name__)
            self.send_error(502)

    def _forward(self):
        u = urlsplit(self.path)
        host, port = (u.hostname or ""), (u.port or 80)
        target = f"{host}:{port}"
        if not allowed(host, port):
            return self._deny("http", target, "host not in allow list")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        try:
            headers, used = swap_keys(headers, target)
        except PermissionError as e:
            return self._deny("keymap", target, str(e))
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        try:
            conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
            status = self._relay(conn, self.command, path, headers, self._body())
            audit("http", "allow", target, status=status, **({"key": used[0]} if used else {}))
        except OSError as e:
            audit("http", "error", target, why=type(e).__name__)
            self.send_error(502)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = _handle

    # --- HTTPS tunnels ---
    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        port = int(port) if port.isdigit() else 443
        target = f"{host}:{port}"
        if not allowed(host, port):
            return self._deny("connect", target, "host not in allow list")
        try:
            up = socket.create_connection((host, port), timeout=TIMEOUT)
        except OSError as e:
            audit("connect", "error", target, why=type(e).__name__)
            return self.send_error(502)
        audit("connect", "allow", target)
        self.send_response(200, "Connection established")
        self.end_headers()
        socks = [self.connection, up]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 30)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (up if s is self.connection else self.connection).sendall(data)
        finally:
            up.close()


def main():
    read_key()  # fail fast if the secret is missing
    audit("start", "info", f"0.0.0.0:{LISTEN_PORT}", allow=sorted(ALLOW))
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
