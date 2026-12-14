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


class H(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _any(self):
        if self.path != "/healthz":
            with open(LOG, "a", encoding="utf-8") as f:
                auth = self.headers.get("Authorization")
                rec = {"ts": time.time(), "method": self.command, "path": self.path}
                if auth:   # spec 007: a short hash, so tests can tell which key arrived without logging it
                    rec["auth_sha"] = hashlib.sha256(auth.encode()).hexdigest()[:16]
                f.write(json.dumps(rec) + "\n")
        body = f"{NAME} ok\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _any


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    open(LOG, "a").close()
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), H).serve_forever()
