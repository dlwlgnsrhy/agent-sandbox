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
A provider can also open addresses itself (images by URL, its own web tools, remote MCP), which
would walk around ALLOW_HOSTS, so a body that asks for that is refused (spec 023).

With CALLERS_FILE one proxy serves several agents, each on a network of its own (spec 017).
Who is asking is decided by the network the request arrived on, never by what the agent wrote,
and destinations, models, tool keys and a token budget are looked up per agent. Agents of one tenant
may hand each other work under /agents if the policy file says so (spec 018, links.py).

Every decision is written as one JSON line to AUDIT_FILE and stdout, with the caller's
address, model and token counts. Keys and bodies are never logged.
"""
import http.client
import ipaddress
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

import links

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
# spec 023: tools the agent runs itself. Any other kind may run at the provider, so it has to be named in LLM_TOOL_TYPES.
OWN_TOOLS = {None, "custom", "function"} | {t.strip() for t in os.environ.get("LLM_TOOL_TYPES", "").split(",") if t.strip()}
INLINE_SOURCES = {"base64", "text", "content"}
URL_FIELDS = {"image_url", "file_url", "video_url", "audio_url"}
PROVIDER_SIDE = ("mcp_servers", "web_search_options", "container")   # top-level fields that make the provider reach out or run code
UPSTREAM_CA_FILE = os.environ.get("UPSTREAM_CA_FILE", "")   # empty: the system's certificate authorities
MAX_BODY = int(os.environ.get("MAX_BODY", str(32 * 1024 * 1024)))
MASK = b"[key removed by egress]"
CALLERS_FILE = os.environ.get("CALLERS_FILE", "")
_lock = threading.Lock()


class Policy:
    """What one caller may do. Without CALLERS_FILE there is one, built from the environment, for everybody."""

    def __init__(self, allow, models, key_map, who=None, net=None, max_tokens=0, card=None, asks=None):
        self.allow, self.models, self.key_map = set(allow), set(models), dict(key_map)
        self.who, self.net, self.max_tokens = who or {}, net, max_tokens
        self.card, self.asks = card, asks or {}
        self.spent, self.held, self.uncounted = 0, 0, False

    def hold(self, n):
        """Set n tokens aside for a call about to start. Returns a refusal, or None."""
        with _lock:
            if self.max_tokens and self.uncounted:
                return "token budget: an earlier answer had no token count"
            if self.max_tokens and self.spent + self.held >= self.max_tokens:
                return f"token budget used up: {self.spent} of {self.max_tokens}"
            self.held += n
            return None

    def release(self, n):
        with _lock:
            self.held -= n

    def settle(self, n, status, seen, cut=False):
        """The final count comes at the end of a stream. A caller that hangs up before it is charged all it asked for."""
        with _lock:
            self.held -= n
            self.spent += seen.get("tokens_in", 0) + max(seen.get("tokens_out", 0), n if cut else 0)
            if status is not None and status < 400 and "tokens_out" not in seen:
                self.uncounted = True


def load_callers(path):
    """{address this proxy has on the caller's network: Policy}. A mistake in the file stops the proxy, not the check."""
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    out = {}
    for c in doc["callers"]:
        net = ipaddress.ip_network(c["net"])
        if ipaddress.ip_address(c["listen"]) not in net or c["listen"] in out:
            raise ValueError(f"{c['agent']}: listen address outside its network or used twice")
        if any(net.overlaps(p.net) for p in out.values()):
            raise ValueError(f"{c['agent']}: network shared with another agent")
        if not c["models"]:
            raise ValueError(f"{c['agent']}: name the models it may use")
        out[c["listen"]] = Policy([h.lower() for h in c["allow"]], c["models"], {k.lower(): v for k, v in c["keys"].items()},
                                  {"tenant": doc["tenant"], "agent": c["agent"]}, net, int(c["max_tokens"]), c.get("card"), c.get("asks"))
    by = {p.who["agent"]: p for p in out.values()}
    for me, p in by.items():
        if any(to == me or to not in by or not by[to].card for to in p.asks):
            raise ValueError(f"{me}: asks names an agent that takes in no work, or nobody")
        if any(w not in by or by[w].card for ws in p.asks.values() for w in ws):
            raise ValueError(f"{me}: work can only start with an agent that takes in none")
        if p.card and ipaddress.ip_address(p.card["at"].rsplit(":", 1)[0]) not in p.net:
            raise ValueError(f"{me}: its card points outside its own network")
    return out


def resume_budgets(callers, path):
    """A restart must not hand out the budget again: count what the audit log says was used."""
    by = {p.who["agent"]: p for p in callers.values()}
    try:
        with open(path, encoding="utf-8") as f:
            rows = [json.loads(x) for x in f if x.strip()]
    except FileNotFoundError:
        return
    for r in rows:
        if r.get("kind") == "llm" and r.get("decision") == "allow":
            for p in {by[n] for n in (r.get("agent"), r.get("for")) if n in by}:   # whoever the work was for paid too
                p.settle(0, r.get("status"), r)
                p.spent += r.get("tokens_charged", 0)


def read_key():
    with open(KEY_FILE, encoding="utf-8") as f:
        return f.read().strip()


def audit(kind, decision, target, **extra):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind,
           "decision": decision, "target": target, **extra}
    line = json.dumps(rec, ensure_ascii=False).encode("utf-8", "backslashreplace").decode()   # half a character in a name must not cost the record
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


def swap_keys(headers, target, key_map):
    """Return (headers with real keys, key names used) or raise PermissionError(reason)."""
    names = placeholders(headers)
    if not names:
        return headers, []
    bound = key_map.get(target.lower())
    wrong = [n for n in names if n != bound]
    if wrong:
        raise PermissionError(f"placeholder for {','.join(sorted(set(wrong)))} not bound to {target}")
    with open(os.path.join(SECRETS_DIR, bound), encoding="utf-8") as f:
        real = f.read().strip()
    return {k: v.replace(PLACEHOLDER + bound, real) for k, v in headers.items()}, [bound]


def reaches_out(doc):
    """What in this request would have the provider open an address or run something for the agent, or None."""
    for field in PROVIDER_SIDE:
        if doc.get(field) not in (None, [], ""):
            return field
    if isinstance(doc.get("prompt"), dict):   # a prompt kept at the provider brings its own tools, unseen here
        return "a prompt kept at the provider"
    todo = [doc]
    while todo:
        node = todo.pop()
        if isinstance(node, list):
            todo += node
        elif isinstance(node, dict):
            tools = node.get("tools") or []   # at the top, or tucked into an item of the conversation
            for tool in tools if isinstance(tools, list) else [tools]:
                kind = tool.get("type") if isinstance(tool, dict) else "?"
                if (kind if kind is None else str(kind)) not in OWN_TOOLS:
                    return f"tool type {str(kind)[:60]}"
            source = node.get("source")
            if isinstance(source, dict) and str(source.get("type")) not in INLINE_SOURCES:
                return f"source type {str(source.get('type'))[:60]}"
            for field in URL_FIELDS & node.keys():
                url = node[field].get("url") if isinstance(node[field], dict) else node[field]
                if url is not None and not str(url).lower().startswith("data:"):
                    return f"{field} that is not inline"
            # what the model handed to the agent's own tool is not opened by the provider
            todo += [v for k, v in node.items() if k != "tools" and not (k == "input" and node.get("type") == "tool_use")]
    return None


def model_of(body, encoding):
    """(the one model this JSON body names, its max_tokens) or raise ValueError(reason). A body two parsers could read differently is refused."""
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
    asked = reaches_out(doc)
    if asked:
        raise ValueError(f"has the provider reach out: {asked}")
    most = doc.get("max_tokens") or doc.get("max_completion_tokens") or doc.get("max_output_tokens") or 0
    return model, most if isinstance(most, int) and most > 0 else 0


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


CALLERS = {}
LINKS = links.Links([])
EVERYBODY = Policy(ALLOW, LLM_MODELS, KEY_MAP)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "egress"

    def log_message(self, *_):  # audit() is the log
        pass

    def setup(self):
        super().setup()
        self.policy = CALLERS.get(self.connection.getsockname()[0]) if CALLERS_FILE else EVERYBODY
        if CALLERS_FILE and self.policy and ipaddress.ip_address(self.client_address[0]) not in self.policy.net:
            self.policy = None

    def _whose_work(self):
        """Fixed when a request starts: the policy of whoever started the work this agent is doing for somebody else."""
        self.sponsor = LINKS.works_for(self.policy.who["agent"]) if self.policy and self.policy.who else None

    def _audit(self, kind, decision, target, **extra):
        audit(kind, decision, target, client=self.client_address[0], **(self.policy.who if self.policy else {}),
              **({"for": self.sponsor.who["agent"]} if self.sponsor else {}), **extra)

    def _stranger(self):
        """With CALLERS_FILE, a request that did not arrive on a known agent's network gets nothing."""
        if self.policy or (self.path == "/healthz" and self.client_address[0] == "127.0.0.1"):
            return False
        self._deny("caller", self.path.split("?")[0][:200], "not on a known agent's network")
        return True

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

    def _relay(self, conn, method, path, headers, body, secret="", usage=None, settle=None):
        """Pass the answer on as it arrives, masking `secret`. Returns (status, times the secret was masked).

        settle(status) runs before the end of the answer goes out: the caller's next call must already see this one counted.
        """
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
                if settle and resp.isclosed():
                    settle(resp.status)
                send(mask.feed(data))
            if resp.length:  # upstream stopped early: do not make a cut answer look complete
                raise http.client.IncompleteRead(b"", resp.length)
            if settle:
                settle(resp.status)
            send(mask.feed(b"", last=True))
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            self.cut = True
            self.close_connection = True  # headers are gone: cutting the connection is the only honest signal
            self._audit("relay", "error", f"{conn.host}:{conn.port}", why="answer cut short")
        return resp.status, hits + mask.hits

    # --- LLM route and forward proxy for plain HTTP ---
    def _handle(self):
        self._whose_work()
        if self._stranger() or self._framing_refused():
            return None
        if self.path.startswith("/llm/"):
            return self._llm()
        if self.path.startswith("http://"):
            return self._forward()
        if CALLERS_FILE and self.path.split("?")[0].split("/")[1:2] == ["agents"]:
            return links.serve(LINKS, self)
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
        body, info, most, models = self._body(), {}, 0, self.policy.models
        try:
            model, most = model_of(body, self.headers.get("Content-Encoding"))
            info["model"] = model[:200]
        except ValueError as e:
            return self._deny("llm", target, f"body refused: {e}")
        if models != {"*"} and info["model"] not in models:
            return self._deny("llm", target, f"model not allowed: {info['model']}")
        counted = not path.split("?")[0].endswith("/count_tokens")
        payers = [self.policy, *([self.sponsor] if self.sponsor else [])] if counted else []
        for i, p in enumerate(payers):
            over = p.hold(most)
            if over:
                [q.release(most) for q in payers[:i]]
                return self._deny("llm", target, over if p is self.policy else f"{p.who['agent']}, whose work this is: {over}", 429)
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP and k.lower() not in CLIENT_KEY_HEADERS and k.lower() != "host"}
        key, usage, t0 = read_key(), Usage(), time.time()
        headers |= {"Authorization": f"Bearer {key}"} if route in BEARER_ROUTES else {"x-api-key": key}
        headers["Host"] = up.netloc
        done = []

        def settle(status):
            if not done:
                done.append(status)
                [p.settle(most, status, usage.seen, self.cut) for p in payers]
        self.cut, status = False, None
        try:
            status = self._send_on(("llm", target), up.hostname, port, path, headers, body, key, usage, t0, most, settle,
                                   path=path.split("?")[0], **info,
                                   client_key_dropped=any(h.lower() in CLIENT_KEY_HEADERS for h in self.headers.keys()))
        finally:
            settle(status)

    def _forward(self):
        u = urlsplit(self.path)
        host, port = (u.hostname or ""), (u.port or 80)
        target = f"{host}:{port}"
        if target.lower() not in self.policy.allow:
            return self._deny("http", target, "host not in allow list")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP and k.lower() != "host"}
        try:
            headers, used = swap_keys(headers, target, self.policy.key_map)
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

    def _send_on(self, what, host, port, url, headers, body, secret, usage, t0, most=0, settle=None, **info):
        """Returns the status passed on, or None if no answer was."""
        kind, target = what
        self.cut = False
        if kind == "llm" and TLS:
            conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=TLS)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
        try:
            status, masked = self._relay(conn, self.command, url, headers, body, secret, usage, settle)
            if self.cut and most and usage:  # what settle() charges on top of the counts seen, kept for resume_budgets()
                info["tokens_charged"] = max(0, most - usage.seen.get("tokens_out", 0))
            self._audit(kind, "allow", target, status=status, ms=round((time.time() - t0) * 1000), **info,
                        **(usage.seen if usage else {}), **({"key_masked": masked} if masked else {}))
            return status
        except Refused as e:
            self._deny(kind, target, str(e), 502)
        except (OSError, http.client.HTTPException) as e:
            self._audit(kind, "error", target, why=type(e).__name__)
            self.send_error(502)
        finally:
            conn.close()
        return None

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = _handle

    # --- HTTPS tunnels ---
    def do_CONNECT(self):
        self._whose_work()
        if self._stranger():
            return None
        host, _, port = self.path.rpartition(":")
        port = int(port) if port.isdigit() else 443
        target = f"{host}:{port}"
        if target.lower() not in self.policy.allow:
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
    if not CALLERS_FILE and not LLM_MODELS:
        raise SystemExit("set LLM_MODELS to the models the key may be used for (or * for any)")
    if up.scheme == "https":
        TLS = ssl.create_default_context(cafile=UPSTREAM_CA_FILE or None)
    if CALLERS_FILE:
        CALLERS.update(load_callers(CALLERS_FILE))
        LINKS.by.update({p.who["agent"]: p for p in CALLERS.values()})
        with open(AUDIT_FILE, "a", encoding="utf-8"):   # budgets are counted from it after a restart: no log, no start
            pass
        resume_budgets(CALLERS, AUDIT_FILE)
        for p in CALLERS.values():
            audit("start", "info", f"0.0.0.0:{LISTEN_PORT}", **p.who, allow=sorted(p.allow), spent=p.spent, max_tokens=p.max_tokens)
    else:
        audit("start", "info", f"0.0.0.0:{LISTEN_PORT}", allow=sorted(ALLOW))
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
