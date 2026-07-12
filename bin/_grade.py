#!/usr/bin/env python3
"""Grade one exercise. Invoked by bin/check and bin/solution (as root).

    _grade.py <module#> <exercise#> <answer|solution>

Grading is uniform across the course. Your answer script prints exactly one line:

    FLAG: <the thing the task asked you to obtain>

…and the meta file says what that thing should be:

    expect_secret: password   -> compare to the real (randomised) secret field
    expect_mac: server        -> compare to the server's real MAC address
    expect: $SERVER_IP        -> compare to a value (course.env vars expand)
    expect_any: layer3|3|l3   -> pass if it matches any (case-insensitive)
    mode: patch               -> no FLAG; grade a defensive config change instead

The answer runs where `runin:` says (root ns by default, or the victim/server ns),
with the secret file stripped from its environment — a real attacker doesn't get
to read the answer key, only to capture it off the wire.
"""
from __future__ import annotations

import glob
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
from pathlib import Path

ROOT = Path(os.environ["ROOT"])
STATE = Path(os.environ.get("STATE", ROOT / "lab" / "state"))
SECRET_FILE = os.environ["SECRET_FILE"]
_TTY = sys.stdout.isatty()
GRN, RED, DIM, BLD, RST = (
    ("\033[32m", "\033[31m", "\033[2m", "\033[1m", "\033[0m") if _TTY else ("", "", "", "", "")
)


def ok(msg): print(f"{GRN}✓{RST} {msg}")
def bad(msg): print(f"{RED}✗{RST} {msg}")
def hintline(meta):
    if meta.get("hint"):
        print(f"{DIM}  hint: {meta['hint']}{RST}")


# --------------------------------------------------------------------------- meta
def parse_meta(path: Path) -> dict:
    meta = {}
    if not path.exists():
        return meta
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        meta[k.strip()] = v.strip()
    return meta


def resolve(module: int, exercise: int) -> tuple[Path, Path]:
    mods = sorted(glob.glob(str(ROOT / "modules" / f"{module:02d}-*")))
    if not mods:
        sys.exit(f"no module #{module}")
    exs = sorted(glob.glob(str(Path(mods[0]) / "exercises" / f"{exercise:02d}-*")))
    if not exs:
        sys.exit(f"no exercise #{exercise} in {Path(mods[0]).name}")
    return Path(mods[0]), Path(exs[0])


# --------------------------------------------------------------------- progress
def course_order() -> list[tuple[int, int, Path]]:
    """Every exercise across the course, in the order a learner walks them."""
    out = []
    for mod in sorted(glob.glob(str(ROOT / "modules" / "*"))):
        for ex in sorted(glob.glob(str(Path(mod) / "exercises" / "*"))):
            out.append((int(Path(mod).name.split("-")[0]),
                        int(Path(ex).name.split("-")[0]), Path(ex)))
    return out


def mark_passed(module: int, exercise: int) -> None:
    d = STATE / "progress"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{module:02d}-{exercise:02d}").write_text("")  # bin/check reads these


def point_to_next(module: int, exercise: int) -> None:
    order = course_order()
    for i, (m, e, _) in enumerate(order):
        if m == module and e == exercise:
            if i + 1 < len(order):
                nm, ne, ndir = order[i + 1]
                title = parse_meta(ndir / "meta").get("title", ndir.name)
                print(f"{DIM}  → next: bin/check {nm} {ne} — {title}{RST}")
            else:
                print(f"{GRN}  ★ that was the last written exercise — you're all caught up.{RST}")
            return


# ------------------------------------------------------------------- run a script
def child_env() -> dict:
    env = dict(os.environ)
    env.pop("SECRET_FILE", None)          # the attacker does not get the answer key
    env["PYTHONUNBUFFERED"] = "1"
    return env


def ns_prefix(runin: str) -> list[str]:
    ns = {
        "victim": os.environ["LAB_NS_VICTIM"],
        "server": os.environ["LAB_NS_SERVER"],
        "attacker": os.environ["LAB_NS_ATTACKER"],
    }.get(runin)
    return ["ip", "netns", "exec", ns] if ns else []


def run_script(path: Path, runin: str, timeout: int) -> tuple[str, str]:
    """Return (flag_value, stderr_tail). Empty flag means none was printed."""
    interp = {".py": ["python3"], ".sh": ["bash"]}.get(path.suffix)
    if interp is None:                                   # a .txt answer: contents are the value
        return path.read_text().strip(), ""
    cmd = ns_prefix(runin) + interp + [str(path)]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=child_env())
    except subprocess.TimeoutExpired:
        return "", "(timed out — your script never finished / never captured)"
    flags = re.findall(r"FLAG:\s*(.*)", res.stdout)
    tail = "\n".join(res.stderr.strip().splitlines()[-4:])
    return (flags[-1].strip() if flags else ""), tail


def answer_path(exdir: Path, which: str) -> Path | None:
    for ext in (".py", ".sh", ".txt"):
        p = exdir / f"{which}{ext}"
        if p.exists():
            return p
    return None


# ------------------------------------------------------------------- expected val
def ns_mac(ns_role: str) -> str:
    ns = os.environ["LAB_NS_SERVER"] if ns_role == "server" else os.environ["LAB_NS_VICTIM"]
    out = subprocess.run(["ip", "netns", "exec", ns, "cat", "/sys/class/net/eth0/address"],
                         capture_output=True, text=True)
    return out.stdout.strip()


def secret(field: str) -> str:
    return json.load(open(SECRET_FILE))[field]


# ------------------------------------------------------------------ patch grading
def load_scheme() -> str:
    sys.path.insert(0, str(ROOT / "lab" / "server"))
    import importlib, config  # noqa
    importlib.reload(config)
    return getattr(config, "SCHEME", "http")


def legit_fetch() -> bool:
    """Act as a well-behaved client: can a normal user still sign in and read mail?"""
    sec = json.load(open(SECRET_FILE))
    ip, dom = os.environ["SERVER_IP"], os.environ["LAB_DOMAIN"]
    try:
        if load_scheme() == "https":
            conn = http.client.HTTPSConnection(ip, int(os.environ["HTTPS_PORT"]),
                                               context=ssl._create_unverified_context(), timeout=5)
        else:
            conn = http.client.HTTPConnection(ip, int(os.environ["HTTP_PORT"]), timeout=5)
        conn.request("POST", "/login", f"username={sec['username']}&password={sec['password']}",
                     {"Host": dom, "Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        cookie = r.getheader("Set-Cookie", ""); r.read()
        sid = cookie.split("session=")[1].split(";")[0] if "session=" in cookie else ""
        conn.request("GET", "/inbox", headers={"Host": dom, "Cookie": f"session={sid}"})
        return sec["email_code"] in conn.getresponse().read().decode(errors="replace")
    except Exception:
        return False


def grade_patch(exdir: Path, meta: dict) -> int:
    field = meta.get("expect_secret", "password")
    attack = exdir / "attack.py"
    if not attack.exists():
        sys.exit("patch exercise is missing its reference attack.py")
    captured, _ = run_script(attack, meta.get("runin", "attacker"), int(meta.get("timeout", "30")))
    still_leaks = captured == secret(field)
    works = legit_fetch()
    if still_leaks:
        bad(f"the sniffer still read the {field} in cleartext — the hole is open."); hintline(meta); return 1
    if not works:
        bad("a normal user can no longer sign in — you closed the hole but broke the site."); return 1
    ok(f"PASSED — the {field} no longer leaks and the site still works. Nicely patched.")
    return 0


# -------------------------------------------------------------------------- grade
def grade(exdir: Path, meta: dict, which: str) -> int:
    if meta.get("mode") == "patch":
        return grade_patch(exdir, meta)

    path = answer_path(exdir, which)
    if path is None:
        sys.exit(f"no {which} file in {exdir.name}")
    value, tail = run_script(path, meta.get("runin", "attacker"), int(meta.get("timeout", "30")))

    if "expect_secret" in meta:
        field = meta["expect_secret"]
        if value == secret(field):
            ok(f"PASSED — you captured the {field} off the wire: {value}"); return 0
        bad(f"that isn't the {field} the victim sent. You got: {value or '(nothing)'}")
        if tail: print(f"{DIM}  stderr: {tail}{RST}")
        hintline(meta); return 1

    if "expect_mac" in meta:
        expected = ns_mac(meta["expect_mac"])
    elif "expect_any" in meta:
        options = [o.strip().lower() for o in meta["expect_any"].split("|")]
        if value.lower() in options:
            ok(f"PASSED — {value}"); return 0
        bad(f"expected one of {options}, got: {value or '(nothing)'}"); hintline(meta); return 1
    else:
        expected = os.path.expandvars(meta.get("expect", ""))

    if value.lower() == expected.lower() and expected != "":
        ok(f"PASSED — {value}"); return 0
    bad(f"expected {expected!r}, got: {value or '(nothing)'}")
    if tail: print(f"{DIM}  stderr: {tail}{RST}")
    hintline(meta); return 1


def main() -> int:
    if len(sys.argv) != 4:
        sys.exit("usage: _grade.py <module#> <exercise#> <answer|solution>")
    module, exercise, which = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    _, exdir = resolve(module, exercise)
    meta = parse_meta(exdir / "meta")
    print(f"{BLD}exercise {module}.{exercise} — {meta.get('title', exdir.name)}{RST}")
    rc = grade(exdir, meta, which)
    if rc == 0 and which == "answer":   # solutions don't count as your own progress
        mark_passed(module, exercise)
        point_to_next(module, exercise)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
