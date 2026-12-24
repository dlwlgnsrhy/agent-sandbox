#!/usr/bin/env python3
"""Egress gateway for a sandboxed agent. Standard library only.

The agent container sits on an internal network with no route out. This process is
the only thing attached to both that network and the outside one, so every byte the
agent sends out passes here. Two jobs:

1. LLM route  (/llm/...):  reverse proxy to UPSTREAM_LLM. Whatever key the agent sends
   is dropped and the real key, read from a secret file only this container mounts,
   is added. The agent never holds the real key. UPSTREAM_LLM may be https: this process
   speaks TLS to the provider and checks its certificate (spec 022).
2. Forward proxy (absolute-URI requests and CONNECT): only host:port pairs listed in
   ALLOW_HOSTS pass. Everything else gets 403 before any upstream connection is made.

Holding the key back is not enough: its powers are limited too (spec 013). Only LLM_ROUTES
get the key, only LLM_MODELS may be named, and a key this proxy added is masked if the
answer carries it back. What cannot be inspected (compressed, unparsable) is refused.

Every decision is written as one JSON line to AUDIT_FILE and stdout, with the caller's
address, model and token counts. Keys and bodies are never logged.
"""
import http.client
import json
import os
import re
import select
import socket
import ssl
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
# spec 013: which provider calls the key may be used for, compared literally ("METHOD /path", no decoding)
LLM_ROUTES = {r.strip() for r in os.environ.get(
    "LLM_ROUTES", "POST /v1/messages,POST /v1/messages/count_tokens,POST /v1/chat/completions,POST /v1/responses").split(",") if r.strip()}
LLM_MODELS = {m.strip() for m in os.environ.get("LLM_MODELS", "").split(",") if m.strip()}  # must be set; "*" alone: any model
# spec 022: the header a provider reads its key from depends on the API. Chat Completions and Responses want a bearer token.
BEARER_ROUTES = {"POST /v1/chat/completions", "POST /v1/responses"}
UPSTREAM_CA_FILE = os.environ.get("UPSTREAM_CA_FILE", "")   # empty: the system's certificate authorities
MAX_BODY = int(os.environ.get("MAX_BODY", str(32 * 1024 * 1024)))
MASK = b"[key removed by egress]"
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


def model_of(body, encoding):
    """The one model this JSON body names, or raise ValueError(reason). A body two parsers could read differently is refused."""
    if (encoding or "identity").lower() != "identity":
        raise ValueError("compressed body cannot be checked")

    def no_twice(pairs):
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("a field is given twice")
        return dict(pairs)
    try:
        doc = json.loads(body or b"", object_pairs_hook=no_twice)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("body is not JSON") from None
    model = doc.get("model") if isinstance(doc, dict) else None
    if not isinstance(model, str):
        raise ValueError("no model named")
    return model


class Masker:
    """Replaces a secret in a byte stream. Holds back only bytes that could be the start of the secret."""

    def __init__(self, secret):
        self.secret, self.tail, self.hits = secret.encode() if secret else b"", b"", 0

    def feed(self, data, last=False):
        if not self.secret:
            return data
        data = self.tail + data
        self.hits += data.count(self.secret)
        data = data.replace(self.secret, MASK)
        keep = 0
        if not last:
            for n in range(min(len(self.secret) - 1, len(data)), 0, -1):
                if data.endswith(self.secret[:n]):
                    keep = n
                    break
        self.tail = data[len(data) - keep:]
        return data[:len(data) - keep]


class Usage:
    """Last input/output token counts seen in a JSON or event-stream answer, without keeping the answer.

    The Messages API reports input read from the cache apart from input_tokens; tokens_in is all of it.
    """
    FIELD = re.compile(rb'"(input_tokens|cache_read_input_tokens|cache_creation_input_tokens|prompt_tokens|output_tokens|completion_tokens)"'
                       rb'\s*:\s*(\d+)(?=\D)')
    OUT = (b"output_tokens", b"completion_tokens")

    def __init__(self):
        self.tail, self.last = b"", {}

    @property
    def seen(self):
        side = lambda out: [n for k, n in self.last.items() if (k in self.OUT) == out]
        cached = self.last.get(b"cache_read_input_tokens")
        return ({"tokens_in": sum(side(False))} if side(False) else {}) | ({"tokens_out": sum(side(True))} if side(True) else {}) \
            | ({"tokens_cached": cached} if cached else {})

    def feed(self, data):
        data = self.tail + data
        for name, n in self.FIELD.findall(data):
            self.last[name] = int(n)
        self.tail = data[-64:]


class Refused(Exception):
    """The answer cannot be passed on. Raised before anything was sent to the agent."""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "egress"

    def log_message(self, *_):  # audit() is the log
        pass

    def _audit(self, kind, decision, target, **extra):
        audit(kind, decision, target, client=self.client_address[0], **extra)

    def _deny(self, kind, target, why, status=403):
        self._audit(kind, "deny", target, why=why)
        body = json.dumps({"error": "egress denied", "target": target, "why": why}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _framing_refused(self):
        """Refuse bodies whose length is unknown or too large, before reading them."""
        n = self.headers.get("Content-Length") or "0"
        if self.headers.get("Transfer-Encoding"):
            self._deny("http", self.path.split("?")[0], "send a Content-Length", 411)
        elif len(self.headers.get_all("Content-Length") or []) > 1 or not (n.isascii() and n.isdigit()):
            self._deny("http", self.path.split("?")[0], "bad Content-Length", 400)
        elif int(n) > MAX_BODY:
            self._deny("http", self.path.split("?")[0], "body too large", 413)
        else:
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else None

    def _relay(self, conn, method, path, headers, body, secret="", usage=None):
        """Pass the answer on as it arrives, masking `secret`. Returns (status, times the secret was masked)."""
        if secret:  # a compressed answer could carry the key past the mask
            headers = {k: v for k, v in headers.items() if k.lower() not in ("accept-encoding", "range")}
            headers["Accept-Encoding"] = "identity"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        if secret and (resp.getheader("Content-Encoding") or "identity").lower() != "identity":
            raise Refused("compressed answer to a request that carried a key")
        mask, hits = Masker(secret), 0
        no_body = method == "HEAD" or resp.status in (204, 304)
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in HOP or k.lower() == "content-length":
                continue
            if secret and (secret in v or secret in k):
                hits += 1
                k, v = k.replace(secret, "key-removed"), v.replace(secret, MASK.decode())
            self.send_header(k, v)
        chunked = not no_body and self.request_version == "HTTP/1.1"
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif not no_body:
            self.send_header("Connection", "close")
        self.end_headers()

        def send(data):
            if data:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data) if chunked else data)
                self.wfile.flush()
        try:
            while not no_body:
                data = resp.read1(65536)
                if not data:
                    break
                if usage:
                    usage.feed(data)
                send(mask.feed(data))
            if resp.length:  # upstream stopped early: do not make a cut answer look complete
                raise http.client.IncompleteRead(b"", resp.length)
            send(mask.feed(b"", last=True))
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            self.close_connection = True  # headers are gone: cutting the connection is the only honest signal
            self._audit("relay", "error", f"{conn.host}:{conn.port}", why="answer cut short")
        return resp.status, hits + mask.hits

    # --- LLM route and forward proxy for plain HTTP ---
    def _handle(self):
        if self._framing_refused():
            return None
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
        port = up.port or (443 if up.scheme == "https" else 80)
        target = f"{up.hostname}:{port}"
        path = self.path[len("/llm"):]
        route = f"{self.command} {path.split('?')[0]}"
        if route not in LLM_ROUTES:
            return self._deny("llm", target, f"route not allowed: {route[:200]}")
        body, info = self._body(), {}
        try:
            info["model"] = model_of(body, self.headers.get("Content-Encoding"))[:200]
        except ValueError as e:
            if LLM_MODELS != {"*"}:
                return self._deny("llm", target, f"model policy: {e}")
        if LLM_MODELS != {"*"} and info["model"] not in LLM_MODELS:
            return self._deny("llm", target, f"model not allowed: {info['model']}")
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP and k.lower() not in CLIENT_KEY_HEADERS and k.lower() != "host"}
        key, usage, t0 = read_key(), Usage(), time.time()
        headers |= {"Authorization": f"Bearer {key}"} if route in BEARER_ROUTES else {"x-api-key": key}
        headers["Host"] = up.netloc
        self._send_on(("llm", target), up.hostname, port, path, headers, body, key, usage, t0,
                      path=path.split("?")[0], **info,
                      client_key_dropped=any(h.lower() in CLIENT_KEY_HEADERS for h in self.headers.keys()))

    def _forward(self):
        u = urlsplit(self.path)
        host, port = (u.hostname or ""), (u.port or 80)
        target = f"{host}:{port}"
        if not allowed(host, port):
            return self._deny("http", target, "host not in allow list")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP and k.lower() != "host"}
        try:
            headers, used = swap_keys(headers, target)
        except PermissionError as e:
            return self._deny("keymap", target, str(e))
        headers["Host"] = host if port == 80 else target  # what was checked, not what the agent wrote
        key = ""
        if used:
            with open(os.path.join(SECRETS_DIR, used[0]), encoding="utf-8") as f:
                key = f.read().strip()
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        self._send_on(("http", target), host, port, path, headers, self._body(), key, None, time.time(),
                      **({"key": used[0]} if used else {}))

    def _send_on(self, what, host, port, url, headers, body, secret, usage, t0, **info):
        kind, target = what
        if kind == "llm" and TLS:
            conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=TLS)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
        try:
            status, masked = self._relay(conn, self.command, url, headers, body, secret, usage)
            self._audit(kind, "allow", target, status=status, ms=round((time.time() - t0) * 1000), **info,
                        **(usage.seen if usage else {}), **({"key_masked": masked} if masked else {}))
        except Refused as e:
            self._deny(kind, target, str(e), 502)
        except (OSError, http.client.HTTPException) as e:
            self._audit(kind, "error", target, why=type(e).__name__)
            self.send_error(502)
        finally:
            conn.close()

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
            self._audit("connect", "error", target, why=type(e).__name__)
            return self.send_error(502)
        self._audit("connect", "allow", target)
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


TLS = None


def main():
    global TLS
    read_key()  # fail fast if the secret is missing
    up = urlsplit(UPSTREAM_LLM)
    if up.scheme not in ("http", "https") or not up.hostname or up.path.strip("/"):
        raise SystemExit("UPSTREAM_LLM must be http://host[:port] or https://host[:port]")
    if not LLM_MODELS:
        raise SystemExit("set LLM_MODELS to the models the key may be used for (or * for any)")
    if up.scheme == "https":
        TLS = ssl.create_default_context(cafile=UPSTREAM_CA_FILE or None)
    audit("start", "info", f"0.0.0.0:{LISTEN_PORT}", allow=sorted(ALLOW))
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
