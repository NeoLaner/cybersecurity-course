#!/usr/bin/env python3
"""Mint a fresh set of lab secrets and write them to lab/state/secret.json.

Run once every time the lab comes up (bin/lab up / bin/check reset). Because the
values are random per run, an exercise answer can never hard-code them: the only
way to "know" the password / session cookie / email code is to actually capture
it off the wire — exactly the skill each attack exercise grades.

Who reads this file:
  - the server  (to know which password is valid, which cookie to hand out)
  - the victim  (the legitimate user — it knows its own password)
  - the checker (to compare what your exploit captured against the truth)
The attacker (your answer script) must NOT read it — that would be cheating.
"""
from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path


def mint() -> dict[str, str]:
    return {
        "username": "alice",
        # The three things a real attacker wants off an unencrypted session:
        "password": "PW-" + secrets.token_hex(6),        # sent in the POST body
        "session": secrets.token_hex(16),                # handed back as a cookie
        "email_code": "MFA-" + secrets.token_hex(4),     # inside a private email
    }


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("state") / "secret.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(mint(), indent=2) + "\n")
    print(f"minted fresh secrets -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
