# Module 01 — The network stack

> **Goal:** understand what actually happens when one machine sends data to
> another — the layers a message passes through, and why every one of those
> layers is a place an attacker can watch or meddle.

When Alice's browser loads `bank.lab`, no single magic step carries her request
across the network. The request is handed **down through a stack of layers**, each
adding its own wrapper, sent as electrical/optical/radio signals, then handed
**up through the same stack** on the other side. Understanding that stack is the
foundation of everything else in this course — because each layer is a distinct
opportunity to **sniff** (read) or **spoof** (forge) traffic.

## Two models: TCP/IP and OSI

There are two common ways to name the layers. The **TCP/IP model** (4 layers) is
what the internet actually runs on; the **OSI model** (7 layers) is the older
teaching reference you'll still hear quoted ("that's a layer-7 problem").

| TCP/IP layer | OSI equivalent | Job | Example | Address it uses |
|---|---|---|---|---|
| **Application** | 5–7 | The actual content | HTTP, DNS, TLS | — (URLs, names) |
| **Transport** | 4 | Deliver to the right *program*, reliably or not | TCP, UDP | **port** (e.g. 443) |
| **Internet** | 3 | Get a packet across networks to the right *host* | IP, ICMP | **IP address** |
| **Link** | 1–2 | Move a frame across one physical hop | Ethernet, Wi-Fi, ARP | **MAC address** |

Read it top-down as "what am I trying to say," bottom-up as "how does one bit of
copper carry it." Each later module in Part A drills into one layer: ARP and
Ethernet (link), IP and routing (internet), TCP/UDP (transport), DNS and HTTP
(application).

## Encapsulation: wrappers inside wrappers

Going *down* the stack, each layer wraps the layer above it in its own header
(and sometimes trailer). By the time Alice's `GET /inbox` hits the wire, it looks
like a set of nested envelopes:

```
┌ Ethernet header (src/dst MAC) ─────────────────────────────────┐
│ ┌ IP header (src/dst IP) ────────────────────────────────────┐ │
│ │ ┌ TCP header (src/dst port, seq/ack) ────────────────────┐ │ │
│ │ │  GET /inbox HTTP/1.1  Host: bank.lab  Cookie: session=… │ │ │
│ │ └────────────────────────────────────────────────────────┘ │ │
│ └────────────────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────┘
```

The receiver reverses this: the link layer strips the Ethernet frame, hands the
IP packet up; the internet layer strips the IP header, hands the TCP segment up;
and so on until the application sees the original `GET /inbox`.

**Why an attacker cares:** if the innermost payload is plaintext HTTP (Module 07),
anyone who can read the frames — the whole point of a sniffer — reads the cookie
and the email directly. Wrap that payload in TLS (HTTPS) and the outer envelopes
still leak *who is talking to whom* (the IP/port metadata) but the *contents*
become ciphertext.

## What happens when Alice loads a page (the whole trip, briefly)

1. **DNS** (Module 05): turn the name `bank.lab` into an IP address, `10.13.0.10`.
2. **ARP** (Module 03): to send to `10.13.0.10` on the local segment, find its
   **MAC** address.
3. **TCP** (Module 04): open a connection to port 80/443 with a 3-way handshake.
4. **TLS** (Module 06): if HTTPS, negotiate encryption.
5. **HTTP** (Module 06): finally send `GET /` and get the page back.

Every step is a layer doing its job — and every step is attackable. This module
is just the map; the rest of Part A walks each road.

## TTL: proof the packet came back

One field you'll meet immediately is the IP header's **Time To Live (TTL)**. Each
router that forwards a packet decrements it by one; at zero the packet is dropped
(this is what stops packets looping forever, and what `traceroute` exploits).
Linux sends with a TTL of **64** by default. When two machines are on the **same
segment** — as in our lab — there is no router in between, so the TTL you receive
is unchanged from the sender's default. Seeing `ttl=64` on a reply is a small but
real observation: the packet went all the way down Alice's stack, across the wire,
up the server's stack, and a reply came all the way back.

## Reference

- [RFC 1122 — Requirements for Internet Hosts (the layered model)](https://www.rfc-editor.org/rfc/rfc1122)
- [RFC 791 — Internet Protocol (IP header, TTL)](https://www.rfc-editor.org/rfc/rfc791)
- [Cloudflare — What is the OSI model?](https://www.cloudflare.com/learning/ddos/glossary/open-systems-interconnection-model-osi/)
- [Cloudflare — What is the network layer?](https://www.cloudflare.com/learning/network-layer/what-is-the-network-layer/)
- [MDN — How the web works (overview)](https://developer.mozilla.org/en-US/docs/Learn_web_development/Howto/Web_mechanics/How_does_the_Internet_work)

---

### Exercises

Run `./bin/check 1` to list them; grade one with `./bin/check 1 <n>`. You run
these from your attacker box (`10.13.0.66`) — the lab is up if `./bin/lab status`
is happy.

1. **A packet's round trip** — send an ICMP echo to the server and report the
   TTL of the reply.
2. **Name the layer** — which layer carries the IP address?
