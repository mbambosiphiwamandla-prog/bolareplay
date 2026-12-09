"""Mock school parent portal with a deliberate BOLA vulnerability.

Mirrors the shape of the d6 breach pattern: open registration (fake
parent accounts), bearer tokens, and parent records keyed by
sequential IDs that any authenticated account can read.

Run standalone:
    python -m mockportal.server --port 8000
    python -m mockportal.server --port 8000 --secure --rate-limit 60
"""

import argparse
import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .data import generate_parents

PARENT_RE = re.compile(r"^/api/v1/parents/(parent-\d{4,})$")
FEES_RE = re.compile(r"^/api/v1/parents/(parent-\d{4,})/fees$")


class Portal:
    """Holds all portal state. `secure` switches the BOLA vuln off."""

    def __init__(self, parent_count=250, seed=42, secure=False,
                 rate_limit_per_minute=0):
        self.parents = {p["parent_id"]: p
                        for p in generate_parents(parent_count, seed)}
        self.accounts = {}   # email -> {"parent_id", "password", ...}
        self.tokens = {}     # token -> parent_id
        self.secure = secure
        self.rate_limit_per_minute = rate_limit_per_minute
        self._hits = {}        # token -> [timestamps]
        self._next_id = 9001
        self._lock = threading.Lock()

    def register(self, body):
        email = (body or {}).get("email", "").strip().lower()
        password = (body or {}).get("password", "")
        name = (body or {}).get("name", "").strip()
        if not email or "@" not in email or not password or not name:
            return 400, {"error": "name, email and password are required"}
        with self._lock:
            if email in self.accounts:
                return 409, {"error": "account already exists"}
            parent_id = f"parent-{self._next_id:04d}"
            self._next_id += 1
            token = "tok-" + uuid.uuid4().hex
            self.accounts[email] = {
                "parent_id": parent_id, "password": password, "name": name,
            }
            self.tokens[token] = parent_id
            self.parents[parent_id] = {
                "parent_id": parent_id, "full_name": name,
                "sa_id_number": None, "email": email, "phone": None,
                "address": None, "fee_balance_zar": 0.0, "school": None,
            }
        return 201, {"parent_id": parent_id, "token": token, "email": email}

    def login(self, body):
        email = (body or {}).get("email", "").strip().lower()
        password = (body or {}).get("password", "")
        account = self.accounts.get(email)
        if not account or account["password"] != password:
            return 401, {"error": "invalid credentials"}
        token = "tok-" + uuid.uuid4().hex
        self.tokens[token] = account["parent_id"]
        return 200, {"token": token, "parent_id": account["parent_id"]}

    def authenticate(self, headers):
        auth = headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return self.tokens.get(auth[7:])

    def rate_limited(self, token):
        """Record a hit; True when the token is over the per-minute cap."""
        if self.rate_limit_per_minute <= 0:
            return False
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get(token, []) if now - t < 60]
            hits.append(now)
            self._hits[token] = hits
            return len(hits) > self.rate_limit_per_minute


class PortalHandler(BaseHTTPRequestHandler):
    portal = None  # set by make_server
    server_version = "MockSchoolPortal/1.0"

    def log_message(self, *args):  # keep test/demo output clean
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode())
        except (ValueError, UnicodeDecodeError):
            return {}

    def do_POST(self):
        if self.path == "/api/v1/auth/register":
            status, payload = self.portal.register(self._read_body())
        elif self.path == "/api/v1/auth/login":
            status, payload = self.portal.login(self._read_body())
        else:
            status, payload = 404, {"error": "not found"}
        self._send(status, payload)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/v1/health":
            self._send(200, {"status": "ok",
                             "parents": len(self.portal.parents),
                             "secure": self.portal.secure})
            return

        match = PARENT_RE.match(path) or FEES_RE.match(path)
        if not match:
            self._send(404, {"error": "not found"})
            return

        owner_id = self.portal.authenticate(self.headers)
        if owner_id is None:
            self._send(401, {"error": "authentication required"})
            return
        token = self.headers["Authorization"][7:]
        if self.portal.rate_limited(token):
            self._send(429, {"error": "rate limit exceeded"})
            return

        parent_id = match.group(1)
        record = self.portal.parents.get(parent_id)
        if record is None:
            self._send(404, {"error": "parent not found"})
            return
        if self.portal.secure and owner_id != parent_id:
            self._send(403, {"error": "you may only read your own record"})
            return

        if FEES_RE.match(path):
            self._send(200, {
                "parent_id": parent_id,
                "fee_balance_zar": record["fee_balance_zar"],
                "currency": "ZAR",
            })
        else:
            self._send(200, record)


def make_server(host="127.0.0.1", port=8000, **portal_kwargs):
    portal = Portal(**portal_kwargs)
    handler = type("BoundPortalHandler", (PortalHandler,), {"portal": portal})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server, portal


def serve_in_thread(**kwargs):
    """Start the portal on an ephemeral port. Returns (server, portal, url)."""
    kwargs.setdefault("port", 0)
    server, portal = make_server(**kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    return server, portal, url


def main():
    parser = argparse.ArgumentParser(description="Mock school parent portal")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--parents", type=int, default=250)
    parser.add_argument("--secure", action="store_true",
                        help="enforce object ownership (disables the BOLA vuln)")
    parser.add_argument("--rate-limit", type=int, default=0,
                        help="max authenticated requests per token per minute (0 = off)")
    args = parser.parse_args()
    server, _ = make_server(port=args.port, parent_count=args.parents,
                            secure=args.secure,
                            rate_limit_per_minute=args.rate_limit)
    print(f"Mock school portal on http://127.0.0.1:{args.port} "
          f"(parents={args.parents}, secure={args.secure}, "
          f"rate_limit={args.rate_limit}/min)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
