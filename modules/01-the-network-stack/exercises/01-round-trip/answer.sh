#!/usr/bin/env bash
# TODO: ping the bank server once and print the reply's TTL.
#
# 1. Send exactly one echo request:   ping -c1 -W1 "$SERVER_IP"
# 2. Pull the ttl=NN number out of the output.
# 3. Print it as:   FLAG: <ttl>
#
# Then grade with:  ./bin/check 1 1

echo "FLAG: "
