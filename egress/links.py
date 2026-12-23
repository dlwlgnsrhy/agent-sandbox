"""Spec 018: separated agents of one tenant find each other and hand over work, only through this gateway.

Two facts decide everything, and both live here, not in what an agent writes: which network a request came in on
(so who is asking), and whose work that agent is doing right now (so for whom). `asks` in the policy file is
{agent it may ask: [who the work must have started with]}.

Messages are a small part of A2A 1.0: agent cards, and JSON-RPC SendMessage answered with one message, text only.
Nothing is passed through as it came: the text is taken out and put in a new message.
"""
import http.client
import json
import os
import queue
import socket
import threading
import time
import uuid

A2A = "1.0"
CARD_PATH = "/.well-known/agent-card.json"
MAX_HOPS = int(os.environ.get("MAX_HOPS", "3"))
MAX_ASK = int(os.environ.get("MAX_ASK", str(64 * 1024)))
MAX_ANSWER = int(os.environ.get("MAX_ANSWER", str(256 * 1024)))
ASK_TIMEOUT = float(os.environ.get("ASK_TIMEOUT", "600"))
WAKE = float(os.environ.get("ASK_WAKE", "30"))       # a container that finished one job needs a moment to come back
PUBLIC = os.environ.get("PUBLIC_URL", "http://egress:8080")


class No(Exception):
    """A refusal: HTTP status, JSON-RPC code, what the asker is told, and what only the audit log is told."""

    def __init__(self, status, code, told, why=None):
        super().__init__(told)
        self.status, self.code, self.told, self.why = status, code, told, why or told


class Links:
    def __init__(self, policies):
        self.by = {p.who["agent"]: p for p in policies}
        self.now = {}                  # agent -> the line that led to what it is doing now, ("a1", "a2")
        self.lock = threading.Lock()

    def line(self, me):
        return self.now.get(me, (me,))

    def works_for(self, me):
        """The policy of whoever started the work `me` is doing, if that is somebody else."""
        first = self.line(me)[0]
        return self.by.get(first) if first != me else None

    def closed(self, me, to):
        """Why `me` may not ask `to` now, or None. An agent that takes in work never starts any, so without work it may ask nobody."""
        if to not in self.by[me].asks:
            return "not in its list"
        if self.line(me)[0] not in self.by[me].asks[to]:
            return f"not for work that {self.line(me)[0]} started"
        return None

    def cards(self, me):
        with self.lock:
            return [card(n, self.by[n].card) for n in sorted(self.by[me].asks) if not self.closed(me, n)]

    def begin(self, me, to):
        with self.lock:
            why = self.closed(me, to)
            if why:                    # the same words as for a name that does not exist
                raise No(404, -32050, "no such agent", why)
            line = self.line(me)
            if to in line:
                raise No(409, -32051, "that agent is already waiting for this work", "loop: " + " > ".join((*line, to)))
            if len(line) > MAX_HOPS:
                raise No(409, -32052, "this work has been handed on too often", "hops: " + " > ".join((*line, to)))
            if to in self.now:
                raise No(503, -32053, "that agent is busy, ask again later", "busy for " + self.now[to][0])
            self.now[to] = (*line, to)
            return self.now[to]

    def end(self, to):
        with self.lock:
            self.now.pop(to, None)


def card(name, c):
    return {"name": name, "description": c["about"], "version": "1", "capabilities": {},
            "supportedInterfaces": [{"url": f"{PUBLIC}/agents/{name}", "protocolBinding": "JSONRPC", "protocolVersion": A2A}],
            "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
            "skills": [{"id": name, "name": name, "description": c["about"], "tags": c.get("tags", [])}]}


def message(role, text, **metadata):
    return {"messageId": str(uuid.uuid4()), "role": role, "parts": [{"text": text}], **({"metadata": metadata} if metadata else {})}


def text_of(msg, role):
    """The text of an A2A message or ValueError. Files, links and data parts are not taken."""
    if not isinstance(msg, dict) or msg.get("role") != role or not isinstance(msg.get("parts"), list) or not msg["parts"]:
        raise ValueError("not a message")
    out = []
    for p in msg["parts"]:
        if not isinstance(p, dict) or not isinstance(p.get("text"), str) or {"raw", "url", "data"} & set(p):
            raise ValueError("text parts only")
        out.append(p["text"])
    return "\n".join(out)


def hand_over(at, me, text, done):
    """Send the work, return the answer's text. `done` runs only when the other container has hung up, however late:
    until then whatever it does still counts as this work."""
    box = queue.Queue()

    def wait():
        try:
            got = talk(at, me, text)
        except No as e:
            got = e
        except Exception as e:         # never leave the asker waiting for a thread that died
            got = No(502, -32054, "that agent broke off", type(e).__name__)
        done()
        box.put(got)
    threading.Thread(target=wait, daemon=True).start()
    try:
        got = box.get(timeout=ASK_TIMEOUT)
    except queue.Empty:
        raise No(504, -32055, "that agent took too long", "timeout") from None
    if isinstance(got, No):
        raise got
    return got


def talk(at, me, text):
    host, port = at.rsplit(":", 1)
    t0, sock = time.time(), None
    while not sock:
        try:
            sock = socket.create_connection((host, int(port)), timeout=5)
        except OSError:
            if time.time() - t0 > WAKE:
                raise No(502, -32054, "that agent does not answer", "not reachable") from None
            time.sleep(0.3)
    sock.settimeout(None)
    conn = http.client.HTTPConnection(host, int(port))
    with sock.dup() as line:           # http.client closes its own copy as soon as it has read the answer
        conn.sock = sock
        try:
            ask = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": message("ROLE_USER", text, **{"from": me})}}
            conn.request("POST", "/", body=json.dumps(ask).encode(), headers={"Content-Type": "application/json", "A2A-Version": A2A, "Connection": "close"})
            raw = conn.getresponse().read(MAX_ANSWER + 1)
        except (OSError, http.client.HTTPException) as e:
            raise No(502, -32054, "that agent broke off", type(e).__name__) from None
        finally:
            conn.close()
            try:
                while line.recv(65536):
                    pass
            except OSError:
                pass
    if len(raw) > MAX_ANSWER:
        raise No(502, -32056, "the answer was too long", "answer too long")
    try:
        return text_of(json.loads(raw)["result"]["message"], "ROLE_AGENT")
    except (ValueError, KeyError, TypeError, RecursionError):
        raise No(502, -32054, "that agent gave no answer", "no message in the answer") from None


def serve(links, h):
    """Handle one request under /agents for the proxy's handler `h`."""
    me, path = h.policy.who["agent"], h.path.split("?")[0]
    rest = path[len("/agents"):].strip("/")
    name = rest.split("/")[0]
    if h.command == "GET" and not rest:
        found = links.cards(me)
        h._audit("find", "allow", "agents", found=[c["name"] for c in found])
        return reply(h, 200, {"agents": found})
    if h.command == "GET" and rest == name + CARD_PATH:
        found = [c for c in links.cards(me) if c["name"] == name]
        h._audit("find", "allow" if found else "deny", f"agent:{name[:40]}", **({} if found else {"why": "not shown"}))
        return reply(h, 200, found[0]) if found else reply(h, 404, {"error": "no such agent"})
    if h.command != "POST" or not name or rest != name:
        return h._deny("ask", path[:200], "not an agent route")
    t0, rid, info, line = time.time(), None, {}, None
    try:
        raw = h._body() or b""
        if len(raw) > MAX_ASK:
            raise No(413, -32602, f"at most {MAX_ASK} bytes")
        if h.headers.get("A2A-Version") != A2A:
            raise No(400, -32009, f"A2A-Version {A2A} only")
        try:
            doc = json.loads(raw)
            rid = doc.get("id") if isinstance(doc.get("id"), (str, int)) else None
            if doc.get("method") != "SendMessage":
                raise No(400, -32601, "SendMessage only")
            text = text_of(doc["params"]["message"], "ROLE_USER")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            raise No(400, -32602, f"bad message: {e}"[:200]) from None
        line = links.begin(me, name)
        info = {"line": list(line), "bytes_in": len(text.encode())}
        answer = hand_over(links.by[name].card["at"], me, text, lambda: links.end(name))
        h._audit("ask", "allow", f"agent:{name}", ms=round((time.time() - t0) * 1000), bytes_out=len(answer.encode()), **info)
        return reply(h, 200, {"jsonrpc": "2.0", "id": rid, "result": {"message": message("ROLE_AGENT", answer, **{"from": name})}})
    except No as e:
        h._audit("ask", "error" if line else "deny", f"agent:{name[:40]}", why=e.why, **info)
        return reply(h, e.status, {"jsonrpc": "2.0", "id": rid, "error": {"code": e.code, "message": e.told}})


def reply(h, status, doc):
    body = json.dumps(doc, ensure_ascii=False).encode()
    try:
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
    except OSError:        # the asker hung up while it waited
        h.close_connection = True
