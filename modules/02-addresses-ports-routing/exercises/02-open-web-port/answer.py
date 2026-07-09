#!/usr/bin/env python3
# TODO: find which TCP port the bank server is listening on, and print it.
#
# Try connecting to each candidate port; the first one that accepts the
# connection is open. Print it as:   FLAG: <port>
#
# Then grade with:  ./bin/check 2 2
import os
import socket

server = os.environ["SERVER_IP"]
candidates = [22, 80, 443, 8080]

# your code here — loop over candidates, try socket.create_connection((server, port))

print("FLAG: ")
