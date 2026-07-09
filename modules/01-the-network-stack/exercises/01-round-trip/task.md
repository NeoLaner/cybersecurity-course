# 01 · A packet's round trip

You are on your attacker box, `10.13.0.66`. The bank server is at `$SERVER_IP`
(that's `10.13.0.10`). Prove a packet can go all the way there and back through
the stack:

1. Send a **single** ICMP echo request ("ping") to the server.
2. Report the **TTL** of the reply — the number in the `ttl=` field that `ping`
   prints on the reply line.

Edit `answer.sh` so it prints exactly one line:

    FLAG: <ttl>

- `$SERVER_IP` is already set in your environment — you can use it directly.
- Why TTL? It's an IP-header field every reply carries (see the README). On the
  same segment it comes back unchanged, which tells you no router sat in between.

Grade with:  `./bin/check 1 1`
