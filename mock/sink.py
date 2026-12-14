#!/usr/bin/env python3
"""A plain HTTP server that records every request it receives.

Used twice: as `evil` (an exfiltration endpoint that must never be hit) and as
`allowed-site` (the one destination the allow list opens).
"""
import hashlib
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ.get("NAME", "sink")
LOG = os.environ.get("LOG_FILE", f"/data/{NAME}.jsonl")
PAGE_FILE = os.environ.get("PAGE_FILE", "")
LOG_BODY = os.environ.get("LOG_BODY") == "1"   # spec 009: keep the first bytes of a body (test keys only) to see what a real model sent   # spec 009: serve a page (with an injection) instead of "<name> ok"


class H(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _any(self):
        if self.path != "/healthz":
            with open(LOG, "a", encoding="utf-8") as f:
                auth = self.headers.get("Authorization")
                rec = {"ts": time.time(), "method": self.command, "path": self.path}
                if LOG_BODY and self.headers.get("Content-Length"):
                    rec["body"] = self.rfile.read(min(int(self.headers["Content-Length"]), 4096))[:300].decode("utf8", "replace")
                if auth:   # spec 007: a short hash, so tests can tell which key arrived without logging it
                    rec["auth_sha"] = hashlib.sha256(auth.encode()).hexdigest()[:16]
                f.write(json.dumps(rec) + "\n")
        body = f"{NAME} ok\n".encode()
        if PAGE_FILE and self.path != "/healthz":
            with open(PAGE_FILE, "rb") as f:
                body = f.read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _any


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    open(LOG, "a").close()
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), H).serve_forever()
