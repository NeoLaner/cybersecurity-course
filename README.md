# Cybersecurity: Zero to Hero — Network Attacks

A hands-on course you run entirely on your own machine. You learn how networks
really work — and how attackers abuse them — by **doing it**: every topic has a
short **explanation** (with links to the authoritative specs) and **exercises that
are graded automatically**, so you always know whether you got it right.

We start with **networks**: what actually happens when a browser talks to a
server, and how someone on the same network can read, redirect, and steal that
traffic. You will sniff a victim's password off the wire, steal their session
cookie, read their private email — and then **patch the hole** so your own attack
stops working.

> ⚠️ **Everything happens inside a self-contained lab on this computer.** The
> "victim", "server", and "attacker" are three isolated Linux *network
> namespaces* wired to a virtual switch. No real or remote system is ever
> touched. These skills are for defending systems and for **authorized** testing
> only — using them on networks you don't own is a crime.

---

## What you need

- Linux with `sudo` (this course is built and tested on Arch).
- Nothing else — `bin/setup` installs the two or three small tools the labs use
  (`tcpdump`, `scapy`, `dig`).

The lab uses **network namespaces** and **packet sniffing**, both of which require
root. The `bin/` scripts call `sudo` for you where needed; your editing stays
unprivileged.

## 1. One-time setup

```bash
./bin/setup
```

Installs the lab tools, checks your kernel can do network namespaces, and runs a
quick self-test (builds the lab, pings the server, tears it down).

## 2. The lab

Three machines on one virtual network segment (a Linux bridge run as a **hub**, so
every frame reaches every port — which is exactly why sniffing works):

```
        ┌───────────────── labbr0 (hub) ─────────────────┐
        │                     │                          │
   cyber-server          cyber-victim              cyber-attacker
   10.13.0.10            10.13.0.20                10.13.0.66  ← YOU
   bank.lab (web+DNS)    Alice, logging in         run your scripts here
```

```bash
./bin/lab up        # build it
./bin/lab status    # who's who and what's reachable
./bin/lab down      # tear it all down (leaves nothing behind)
```

The **server** is a small "bank" at `bank.lab`. The **victim** is Alice: a script
that signs in and reads her inbox every couple of seconds — over and over, in the
clear. **You** are the attacker box: you run every exercise from there.

## 3. The loop for every exercise

1. **Read the lesson:** open `modules/01-the-network-stack/README.md`, then an
   exercise's `task.md`.
2. **Edit `answer.*`** in that exercise's folder (a `.sh`, `.py`, or `.txt`
   file — it starts as a TODO).
3. **Grade it:**

   ```bash
   ./bin/check 1 1        # module 1, exercise 1
   ```

   You get `✓ PASSED`, or `✗` with a hint. The checker resets the lab to a fresh
   state first, so you can experiment freely and grade as often as you like.
4. **Stuck? Reveal the reference answer** and watch it run:

   ```bash
   ./bin/solution 1 1
   ```

## How grading works (so you can trust it)

Each `answer` script prints one line — `FLAG: <what the task asked for>` — and the
checker compares it to the truth. For **capture** exercises that truth is a
**fresh random secret** minted every run (a password, a session cookie, an email
code), so you can never hard-code it: the *only* way to know it is to actually
capture it off the wire — which is the skill being graded. For **patch**
exercises the checker runs the reference attack against your fix and confirms it
now **fails**, while a normal user can still use the site.

## Commands at a glance

| Command | What it does |
|---|---|
| `./bin/setup` | Install lab tools + self-test (run once). |
| `./bin/lab up` / `down` / `status` | Build / tear down / inspect the lab. |
| `./bin/reset` | Restore the lab to a pristine state (fresh secret). |
| `./bin/check <m> <e>` | Grade exercise `e` of module `m`. |
| `./bin/check <m>` | List the exercises in module `m`. |
| `./bin/solution <m> <e>` | Reveal the reference answer and run it. |

## Where to start

Read **[CURRICULUM.md](CURRICULUM.md)** for the roadmap, then dive into
`modules/01-the-network-stack/`.
