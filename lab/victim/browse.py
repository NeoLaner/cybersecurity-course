#!/usr/bin/env python3
"""The victim: Alice, quietly using bank.lab over and over.

Runs inside the `cyber-victim` namespace in a loop. Every couple of seconds she
signs in with her real password and opens her inbox — the same thing a real user
does all day. While the server speaks http:// every one of those requests is
readable by anyone on the segment; that is the whole point of module 07.

She reads config.SCHEME to know whether to talk http or https, and reads her own
password from the shared secret file (she's the legitimate user — she knows it).
Your attacker script does NOT get to read that file.
"""
from __future__ import annotations

import http.client
import json
import os
import ssl
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import config  # noqa: E402

SERVER_IP = os.environ["SERVER_IP"]
HTTP_PORT = int(os.environ.get("HTTP_PORT", "80"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "443"))
DOMAIN = os.environ.get("LAB_DOMAIN", "bank.lab")
SECRET_FILE = os.environ["SECRET_FILE"]


def connect() -> http.client.HTTPConnection:
    if getattr(config, "SCHEME", "http") == "https":
        # Encryption is what defeats the sniffer. Verifying the cert defends
        # against active MITM — a *later* module — so we don't do it here.
        ctx = ssl._create_unverified_context()
        return http.client.HTTPSConnection(SERVER_IP, HTTPS_PORT, context=ctx, timeout=5)
    return http.client.HTTPConnection(SERVER_IP, HTTP_PORT, timeout=5)


def one_session() -> None:
    with open(SECRET_FILE) as f:
        sec = json.load(f)
    conn = connect()
    body = f"username={sec['username']}&password={sec['password']}"
    conn.request("POST", "/login", body,
                 {"Host": DOMAIN, "Content-Type": "application/x-www-form-urlencoded"})
    resp = conn.getresponse()
    cookie = resp.getheader("Set-Cookie", "")
    resp.read()
    session = cookie.split("session=")[1].split(";")[0] if "session=" in cookie else ""
    conn.request("GET", "/inbox", headers={"Host": DOMAIN, "Cookie": f"session={session}"})
    conn.getresponse().read()
    conn.close()


def main() -> None:
    while True:
        try:
            one_session()
        except Exception:
            pass  # server may still be starting, or mid-reset; just retry
        time.sleep(2)


if __name__ == "__main__":
    main()
