#!/usr/bin/env bash
# Shared engine sourced by every bin/ script. Not meant to be run directly.
#
#   - locates the project root and loads course.env (exported to children)
#   - re-execs under sudo when a task needs root (netns, sniffing, low ports)
#   - builds / tears down / resets the network-namespace lab
#   - gives namespace-exec + tidy PASS/FAIL helpers
#
# We deliberately do NOT use `set -e`: this script probes a lot of state that is
# allowed to fail (is the lab up? does this pid still exist?), so we check the
# commands that matter explicitly instead.

set -uo pipefail

# --- Locate project root (this file lives in <root>/bin) and load config -------
_self="$(readlink -f "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$_self")/.." && pwd)"

set -a                       # export everything course.env defines to children
# shellcheck source=/dev/null
source "$ROOT/course.env"
set +a

STATE="$ROOT/${LAB_STATE_DIR}"
SECRET_FILE="$STATE/secret.json"
CERT_FILE="$STATE/server.crt"
KEY_FILE="$STATE/server.key"
export STATE SECRET_FILE CERT_FILE KEY_FILE ROOT

# --- Output --------------------------------------------------------------------
if [ -t 1 ]; then
  C_OK=$'\033[32m'; C_ERR=$'\033[31m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'; C_R=$'\033[0m'
else
  C_OK=""; C_ERR=""; C_DIM=""; C_B=""; C_R=""
fi
ok()   { printf '%s✓%s %s\n' "$C_OK"  "$C_R" "$*"; }
bad()  { printf '%s✗%s %s\n' "$C_ERR" "$C_R" "$*"; }
info() { printf '%s»%s %s\n' "$C_B"   "$C_R" "$*"; }
dim()  { printf '%s%s%s\n'   "$C_DIM" "$*" "$C_R"; }
die()  { bad "$*"; exit 1; }

# --- Root ----------------------------------------------------------------------
ensure_root() {
  if [ "$(id -u)" -ne 0 ]; then
    exec sudo -E "$(readlink -f "$0")" "$@"
  fi
}

# Run a command inside a lab namespace: nsx <ns> <cmd...>
nsx() { ip netns exec "$1" "${@:2}"; }

lab_is_up() {
  ip netns list 2>/dev/null | grep -q "$LAB_NS_SERVER" &&
    ip netns list 2>/dev/null | grep -q "$LAB_NS_VICTIM"
}

# Which TCP port the site currently answers on (depends on config.SCHEME).
svc_port() {
  python3 -c "import sys;sys.path.insert(0,'$ROOT/lab/server');import config;\
print($HTTPS_PORT if getattr(config,'SCHEME','http')=='https' else $HTTP_PORT)"
}

# Environment handed to the lab's own processes (server + victim). These DO get
# the secret file — they are the legitimate parties. Attacker answer scripts do
# not (see bin/_grade.py, which strips it).
_svc_env() {
  printf '%s ' \
    "SERVER_IP=$SERVER_IP" "VICTIM_IP=$VICTIM_IP" \
    "HTTP_PORT=$HTTP_PORT" "HTTPS_PORT=$HTTPS_PORT" "DNS_PORT=$DNS_PORT" \
    "LAB_DOMAIN=$LAB_DOMAIN" "SECRET_FILE=$SECRET_FILE" \
    "CERT_FILE=$CERT_FILE" "KEY_FILE=$KEY_FILE"
}

# --- Lab lifecycle -------------------------------------------------------------
lab_stop_services() {
  local pidf
  for pidf in "$STATE/server.pid" "$STATE/victim.pid"; do
    [ -f "$pidf" ] && kill "$(cat "$pidf")" 2>/dev/null
    rm -f "$pidf"
  done
}

lab_down() {
  lab_stop_services
  ip netns del "$LAB_NS_VICTIM"   2>/dev/null
  ip netns del "$LAB_NS_SERVER"   2>/dev/null
  ip netns del "$LAB_NS_ATTACKER" 2>/dev/null
  ip link del "$LAB_BRIDGE"       2>/dev/null
  ip link del "$SERVER_IF"        2>/dev/null   # stray host-side veths, if any
  ip link del "$VICTIM_IF"        2>/dev/null
  ip link del "$ATTACKER_IF"      2>/dev/null
  return 0
}

# Wire one namespace to the bridge: _wire <ns> <host-if> <ip>
_wire() {
  local ns="$1" hostif="$2" ip="$3" nsif="${2}-p"
  ip link add "$hostif" type veth peer name "$nsif" || die "veth $hostif failed"
  ip link set "$hostif" master "$LAB_BRIDGE"
  ip link set "$hostif" up
  ip link set "$nsif" netns "$ns"
  nsx "$ns" ip link set "$nsif" name eth0
  nsx "$ns" ip addr add "$ip/$LAB_PREFIX" dev eth0
  nsx "$ns" ip link set eth0 up
  nsx "$ns" ip link set lo up
  nsx "$ns" ip route add default via "$LAB_GATEWAY"
}

lab_build_topology() {
  ip link add "$LAB_BRIDGE" type bridge || die "could not create bridge $LAB_BRIDGE"
  ip addr add "$LAB_GATEWAY/$LAB_PREFIX" dev "$LAB_BRIDGE"
  ip link set "$LAB_BRIDGE" up
  ip netns add "$LAB_NS_SERVER"   || die "could not create ns $LAB_NS_SERVER"
  ip netns add "$LAB_NS_VICTIM"   || die "could not create ns $LAB_NS_VICTIM"
  ip netns add "$LAB_NS_ATTACKER" || die "could not create ns $LAB_NS_ATTACKER"
  _wire "$LAB_NS_SERVER"   "$SERVER_IF"   "$SERVER_IP"
  _wire "$LAB_NS_VICTIM"   "$VICTIM_IF"   "$VICTIM_IP"
  _wire "$LAB_NS_ATTACKER" "$ATTACKER_IF" "$ATTACKER_IP"
  # Run the bridge as a hub: with learning off, every unicast frame is flooded to
  # all ports, so the attacker's port sees the victim<->server traffic.
  local p
  for p in "$SERVER_IF" "$VICTIM_IF" "$ATTACKER_IF"; do
    bridge link set dev "$p" learning off flood on
  done
  ip link set "$LAB_BRIDGE" type bridge ageing_time 0 2>/dev/null
}

lab_gen_cert() {
  [ -f "$CERT_FILE" ] && [ -f "$KEY_FILE" ] && return 0
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$KEY_FILE" -out "$CERT_FILE" -subj "/CN=$LAB_DOMAIN" >/dev/null 2>&1 \
    || die "openssl could not generate the lab TLS cert"
}

lab_mint_secret() { python3 "$ROOT/lab/flag.py" "$SECRET_FILE" >/dev/null; }

lab_start_services() {
  # shellcheck disable=SC2046  # word-split of _svc_env is intentional (no spaces in values)
  nohup ip netns exec "$LAB_NS_SERVER" env $(_svc_env) \
    python3 "$ROOT/lab/server/serve.py" >>"$STATE/lab.log" 2>&1 &
  echo $! >"$STATE/server.pid"
  # shellcheck disable=SC2046
  nohup ip netns exec "$LAB_NS_VICTIM" env $(_svc_env) \
    python3 "$ROOT/lab/victim/browse.py" >>"$STATE/lab.log" 2>&1 &
  echo $! >"$STATE/victim.pid"
}

lab_wait_ready() {
  local port; port="$(svc_port)"
  local i
  for i in $(seq 1 40); do
    if nsx "$LAB_NS_VICTIM" python3 -c \
      "import socket;socket.create_connection(('$SERVER_IP',$port),1).close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

lab_up() {
  mkdir -p "$STATE"
  lab_down
  info "building the lab (hub $LAB_BRIDGE; $LAB_NS_VICTIM, $LAB_NS_SERVER, $LAB_NS_ATTACKER)…"
  lab_build_topology
  lab_gen_cert
  lab_mint_secret
  lab_start_services
  if lab_wait_ready; then
    ok "lab is up — server $SERVER_IP, victim $VICTIM_IP, you (attacker) $ATTACKER_IP"
  else
    bad "namespaces are up but the server never answered on port $(svc_port) — see $STATE/lab.log"
  fi
}

# Fresh secret + restart services, keeping the topology (and any config edits).
lab_reset() {
  if ! lab_is_up; then lab_up; return; fi
  lab_stop_services
  lab_mint_secret
  lab_start_services
  lab_wait_ready
}

lab_status() {
  if lab_is_up; then ok "lab is UP"; else bad "lab is DOWN (run: bin/lab up)"; return 0; fi
  printf '  %-8s %-14s %s\n' role ip namespace
  printf '  %-8s %-14s %s\n' server "$SERVER_IP"   "$LAB_NS_SERVER"
  printf '  %-8s %-14s %s\n' victim "$VICTIM_IP"   "$LAB_NS_VICTIM"
  printf '  %-8s %-14s %s\n' you    "$ATTACKER_IP" "$LAB_NS_ATTACKER (run scripts here; sniff on eth0)"
  local port; port="$(svc_port)"
  if nsx "$LAB_NS_VICTIM" python3 -c \
    "import socket;socket.create_connection(('$SERVER_IP',$port),1).close()" 2>/dev/null; then
    ok "web server reachable on $SERVER_IP:$port"
  else
    bad "web server NOT reachable on $SERVER_IP:$port"
  fi
  [ -f "$SECRET_FILE" ] && dim "  a fresh secret is loaded ($SECRET_FILE)"
}
