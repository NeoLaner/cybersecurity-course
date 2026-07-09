# Cybersecurity: Zero to Hero — Curriculum

The roadmap. Each module is a folder under `modules/` with a `README.md`
(explanation + links to the specs) and an `exercises/` folder you grade with
`bin/check`. Work top to bottom — later modules assume earlier ones.

Status legend:  ✅ written  ·  🚧 in progress  ·  ⬜ planned

We are building **Domain I — Networks** first, and within it the two
**foundations** modules are ready to try now. Everything else is planned; the
shape below is the destination, not a promise of order.

---

## Domain I — Networks: how traffic works, and how it's stolen

### Part A — Foundations (how a request actually travels)

| #  | Module | Status |
|----|--------|--------|
| 01 | The network stack — OSI vs TCP/IP, encapsulation, a packet's round trip | ✅ |
| 02 | Addresses, ports & routing — IPv4, CIDR/subnets, ports, the routing table | ✅ |
| 03 | Ethernet & ARP — MACs, frames, how a LAN maps IP → MAC | ⬜ |
| 04 | TCP & UDP — the 3-way handshake, sequence/ack, flags, teardown | ⬜ |
| 05 | DNS & name resolution — resolvers, the root/TLD/authoritative hierarchy, records | ⬜ |
| 06 | HTTP & HTTPS/TLS — request/response, cleartext vs encrypted, what TLS protects | ⬜ |

### Part B — Passive attacks (listening)

| #  | Module | Status |
|----|--------|--------|
| 07 | Sniffing the wire — capture credentials, a session cookie, and a private email; then **patch to HTTPS** | ⬜ |
| 08 | Traffic analysis — reassembling sessions, reading a `pcap` | ⬜ |

### Part C — Active attacks (interfering)

| #  | Module | Status |
|----|--------|--------|
| 09 | ARP spoofing — become the man-in-the-middle on a switched LAN | ⬜ |
| 10 | DNS spoofing — answer a name before the real server does | ⬜ |
| 11 | SSL stripping — downgrade HTTPS to HTTP; **defense: HSTS** | ⬜ |
| 12 | Rogue-CA interception — why certificate validation is everything | ⬜ |
| 13 | Session hijacking — riding a stolen cookie; **defense: `Secure`/`HttpOnly`/rotation** | ⬜ |

---

## Later domains (planned)

Once the network domain is solid, the same lab-and-grade format extends to:

| Domain | Sample modules |
|--------|----------------|
| Web / OWASP Top 10 | SQL injection, XSS, CSRF, SSRF, broken access control, auth |
| Cryptography failures | weak hashing, ECB, padding oracles, bad randomness, JWT flaws |
| Binary exploitation | stack buffer overflows, format strings (C + `gdb`) |
| Forensics & detection | log analysis, memory/disk artifacts, writing detections |

---

## The lab, in one picture

```
         labbr0  (a Linux bridge run as a HUB — floods every frame)
        ┌──────────────┬──────────────────┬──────────────┐
   cyber-server    cyber-victim      cyber-attacker (YOU)
   10.13.0.10      10.13.0.20        10.13.0.66
   bank.lab        Alice signs in    run exercises here,
   web + DNS       every ~2s, in     sniff on eth0
                   the clear
```

Reset it to this pristine state any time with `bin/reset` (the checker already
does this before every grade).
