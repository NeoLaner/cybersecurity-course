# 01 · Find your default gateway

Every host keeps a **routing table** that decides where each packet goes. Read
yours and report the **default gateway** — the router everything *off* your subnet
gets handed to.

1. Look at your routing table:  `ip route`
2. Find the `default via <IP>` line, and report that `<IP>`.

Edit `answer.sh` to print:

    FLAG: <gateway-ip>

Grade with:  `./bin/check 2 1`
