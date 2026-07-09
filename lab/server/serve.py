#!/usr/bin/env python3
"""The lab's target: a tiny "online bank" at bank.lab.

Runs inside the `cyber-server` namespace. Three things happen here that an
attacker on the segment would love to steal, and every one of them crosses the
wire in cleartext while SCHEME == "http":

    POST /login   ->  the victim's password sits in the request body
    (response)    ->  the server hands back  Set-Cookie: session=<id>
    GET  /inbox   ->  a private email containing an MFA code comes back

Flip config.SCHEME to "https" (the module-07 patch) and all three are wrapped in
TLS instead — the sniffer then sees only ciphertext.

Also answers DNS A queries for bank.lab so module 05 has something real to resolve.

Config comes from the environment (set by bin/lab): SERVER_IP, HTTP_PORT,
HTTPS_PORT, DNS_PORT, LAB_DOMAIN, plus SECRET_FILE / CERT_FILE / KEY_FILE.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402  (the learner-editable switches)

BIND = "0.0.0.0"
SERVER_IP = os.environ["SERVER_IP"]
HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "443"))
DNS_PORT = int(os.environ.get("DNS_PORT", "53"))
DOMAIN = os.environ.get("LAB_DOMAIN", "bank.lab")
SECRET_FILE = os.environ["SECRET_FILE"]
CERT_FILE = os.environ.get("CERT_FILE", "")
KEY_FILE = os.environ.get("KEY_FILE", "")


def secrets_now() -> dict:
    """Re-read every request so a fresh `lab reset` takes effect immediately."""
    with open(SECRET_FILE) as f:
        return json.load(f)


# --------------------------------------------------------------------------- HTTP
LOGIN_PAGE = """<!doctype html><title>bank.lab</title>
<h1>bank.lab — sign in</h1>
<form method="POST" action="/login">
  <input name="username" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <button>Sign in</button>
</form>"""


class Bank(BaseHTTPRequestHandler):
    server_version = "banklab/1.0"

    def log_message(self, *_args):  # keep the console quiet
        pass

    def _send(self, code: int, body: str, headers: dict[str, str] | None = None):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _cookie(self, session: str) -> str:
        parts = [f"session={session}", "Path=/"]
        if config.COOKIE_HTTPONLY:
            parts.append("HttpOnly")
        if config.COOKIE_SECURE:
            parts.append("Secure")
        return "; ".join(parts)

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            return self._send(200, LOGIN_PAGE)
        if self.path == "/inbox":
            sec = secrets_now()
            cookie = self.headers.get("Cookie", "")
            if f"session={sec['session']}" in cookie:
                body = (
                    "<h1>Inbox</h1><p>From: security@bank.lab</p>"
                    f"<p>Your one-time login code is <b>{sec['email_code']}</b>.</p>"
                )
                return self._send(200, body)
            return self._send(401, "<h1>401</h1><p>Please sign in.</p>")
        return self._send(404, "<h1>404</h1>")

    def do_POST(self):
        if self.path != "/login":
            return self._send(404, "<h1>404</h1>")
        n = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        user = (form.get("username") or [""])[0]
        pw = (form.get("password") or [""])[0]
        sec = secrets_now()
        if user == sec["username"] and pw == sec["password"]:
            return self._send(
                302, "<h1>Signed in</h1>",
                {"Set-Cookie": self._cookie(sec["session"]), "Location": "/inbox"},
            )
        return self._send(403, "<h1>403</h1><p>Bad credentials.</p>")


def serve_http():
    scheme = getattr(config, "SCHEME", "http")
    port = HTTPS_PORT if scheme == "https" else HTTP_PORT
    httpd = ThreadingHTTPServer((BIND, port), Bank)
    if scheme == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT_FILE, KEY_FILE)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"[server] {scheme}://{SERVER_IP}:{port} up", flush=True)
    httpd.serve_forever()


# ---------------------------------------------------------------------------- DNS
def build_dns_reply(query: bytes) -> bytes | None:
    """Answer any A query with SERVER_IP. Minimal, single-question only."""
    if len(query) < 12:
        return None
    tid = query[:2]
    # Walk the QNAME labels to find where the question ends.
    i = 12
    while i < len(query) and query[i] != 0:
        i += query[i] + 1
    i += 1                      # skip the zero-length root label
    qtype = query[i:i + 2]
    question = query[12:i + 4]  # QNAME + QTYPE + QCLASS
    if qtype != b"\x00\x01":    # only A records
        return None
    header = tid + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00"
    answer = (
        b"\xc0\x0c"                     # name: pointer to the question at offset 12
        + b"\x00\x01\x00\x01"          # TYPE A, CLASS IN
        + struct.pack(">I", 30)         # TTL 30s
        + b"\x00\x04"                   # RDLENGTH 4
        + socket.inet_aton(SERVER_IP)   # RDATA
    )
    return header + question + answer


def serve_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((BIND, DNS_PORT))
    print(f"[server] dns udp/{DNS_PORT} up (bank.lab -> {SERVER_IP})", flush=True)
    while True:
        data, addr = sock.recvfrom(512)
        reply = build_dns_reply(data)
        if reply:
            sock.sendto(reply, addr)


def main():
    threading.Thread(target=serve_dns, daemon=True).start()
    serve_http()


if __name__ == "__main__":
    main()
