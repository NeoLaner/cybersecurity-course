#!/usr/bin/env bash
# Send one echo request and print the TTL of the reply.
ttl=$(ping -c1 -W1 "$SERVER_IP" | grep -oE 'ttl=[0-9]+' | head -1 | cut -d= -f2)
echo "FLAG: $ttl"
