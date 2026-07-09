# Module 02 — Addresses, ports & routing

> **Goal:** know how a host is *addressed*, how it decides *where to send* a
> packet, and how a single machine runs many services on different *ports* — the
> three facts every attacker uses to find and reach a target.

Module 01 said the internet layer uses **IP addresses** and the transport layer
uses **ports**. This module makes that concrete: how addresses are structured,
how a host's **routing table** picks the next hop, and how **ports** let one IP
host dozens of services. Recon — figuring out what's on a network and how to
reach it — is built entirely on these.

## IPv4 addresses

An IPv4 address is 32 bits, written as four bytes ("dotted quad"): `10.13.0.10`.
Some ranges are **private** (RFC 1918) — reusable inside any local network, never
routed on the public internet: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
Our lab lives in `10.13.0.0/24`, so every machine is `10.13.0.x`.

## Subnets and CIDR: who is "local"

The `/24` after an address is **CIDR** notation: it says the first **24 bits** are
the *network* and the remaining 8 bits identify the *host* within it. So
`10.13.0.0/24` covers `10.13.0.0`–`10.13.0.255`, and every machine whose first
three octets are `10.13.0` is on the **same subnet**.

This matters enormously, because a host uses it to answer one question for every
packet: **is the destination on my subnet, or not?**

- **Same subnet** → deliver *directly* on the local link. The host just needs the
  destination's MAC address (that's ARP, Module 03).
- **Different subnet** → the host can't reach it directly, so it sends the packet
  to its **default gateway** (a router) and lets the router forward it onward.

## The routing table

That decision is driven by the **routing table**. Inspect yours with:

```bash
ip route
```

You'll see something like:

```
default via 10.13.0.1 dev eth0
10.13.0.0/24 dev eth0 proto kernel scope link src 10.13.0.66
```

Read it top to bottom, most-specific match wins:

- `10.13.0.0/24 dev eth0 … scope link` — "anything in my subnet is directly
  reachable out `eth0`." (`scope link` = no gateway needed.)
- `default via 10.13.0.1` — "everything else, hand to the router at `10.13.0.1`."

The **default gateway** is just the router named on the `default` line. In our lab
it's `10.13.0.1` — the bridge itself. Because the victim, server, and your box are
all in `10.13.0.0/24`, they talk to each other **directly**, never via the
gateway. (That directness is exactly what a later module abuses: if you can lie
about which MAC belongs to `10.13.0.1`, or to the server, you can make a victim
send *you* the frames meant for someone else.)

## Ports: many services, one address

An IP address gets a packet to the right *host*; a **port** number (a 16-bit
value, 0–65535, in the TCP/UDP header) gets it to the right *program* on that
host. The pairing `(IP address, port)` is a **socket** — one endpoint of a
connection.

- **Well-known ports** (0–1023) are reserved for standard services and assigned by
  IANA: `80` HTTP, `443` HTTPS, `53` DNS, `22` SSH, `25` SMTP.
- **Ephemeral ports** (high numbers) are picked by the OS for the client side of a
  connection.

So `10.13.0.10:80` means "the HTTP service on the bank server." Finding which
ports are open on a host — a **port scan** — is the first move of most attacks: it
tells you what's running and therefore what you can attack. The simplest scan just
tries to open a TCP connection to a port; if the connection succeeds, something is
listening.

## Reference

- [RFC 791 — Internet Protocol (addressing)](https://www.rfc-editor.org/rfc/rfc791)
- [RFC 1918 — Address Allocation for Private Internets](https://www.rfc-editor.org/rfc/rfc1918)
- [RFC 4632 — CIDR](https://www.rfc-editor.org/rfc/rfc4632)
- [IANA — Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml)
- [Cloudflare — What is a computer port?](https://www.cloudflare.com/learning/network-layer/what-is-a-computer-port/)
- `man 8 ip-route`

---

### Exercises

Run `./bin/check 2` to list them; grade with `./bin/check 2 <n>`. Run from your
attacker box.

1. **Find your default gateway** — read your routing table and report the gateway
   IP.
2. **Is the bank's web port open?** — do a tiny TCP-connect scan of the server and
   report which port is listening.
