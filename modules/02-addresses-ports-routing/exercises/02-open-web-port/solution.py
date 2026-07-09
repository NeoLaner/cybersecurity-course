#!/usr/bin/env python3
# Minimal TCP-connect scan: the first port that accepts a connection is open.
import os
import socket

server = os.environ["SERVER_IP"]

for port in (22, 80, 443, 8080):
    try:
        socket.create_connection((server, port), timeout=1).close()
        print(f"FLAG: {port}")
        break
    except OSError:
        continue
