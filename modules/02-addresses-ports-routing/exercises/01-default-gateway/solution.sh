#!/usr/bin/env bash
# The default route names the gateway on its "via" field.
gw=$(ip route show default | awk '{print $3}')
echo "FLAG: $gw"
