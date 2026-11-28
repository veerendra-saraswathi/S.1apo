#!/usr/bin/env bash
# D3 end to end: the rollout policy on the live stack, with simulated drones.
#
#   1. both nodes run mavlink-gateway 1.0.0 (first install: nothing to stop)
#   2. two drones fly through node-1's gateway; both nodes are told 1.1.0:
#      node-2, with no drones, upgrades at once; node-1 is held
#   3. an override cannot lift "armed"
#   4. the drones land: node-1 is released and upgrades
#   5. the drones go silent while armed: held; an override with a reason lifts it
#   6. the policy engine is down: nothing can be set
#   7. the audit log
#
# It starts from a FRESH stack: `docker compose down -v` removes this stack's
# own volumes (registry, hub and node state), nothing else. The gateway is
# built from the S1.a checkout as it stands, which needs -status-addr
# (S1.a commit dcee72d or later). Run it with `make d3-demo`.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZOT_IMAGE:?run this with make d3-demo}"
S=bin/s1apo
COMPOSE="docker compose -f deploy/compose.yaml"
S1A=${S1A_DIR:-../S1.a}
# The simulator is stopped by its command line: uv does not pass a kill on to
# the Python it started. The pattern names this demo's port, nothing else.
land() { pkill -f "mavlink-sim/sim.py .*127.0.0.1:14551" 2>/dev/null || true; sleep 1; }
trap land EXIT

say() { printf '\n== %s\n' "$*"; }

# until_fleet EXPR SECONDS, over st(id), run(id), note(id), armed(id)
until_fleet() {
  local expr=$1 secs=$2 i
  for ((i = 0; i < secs; i++)); do
    if $S hub nodes -json 2>/dev/null | python3 -I -c "
import sys,json
n={x['id']:x for x in json.load(sys.stdin)}
def rep(i): return (n.get(i) or {}).get('reported') or {}
def run(i): return (rep(i).get('current') or {}).get('version')
def st(i): return (n.get(i) or {}).get('state')
def note(i): return (n.get(i) or {}).get('note') or ''
def armed(i): return any(v.get('armed') for v in ((rep(i).get('facts') or {}).get('vehicles') or []))
sys.exit(0 if ($expr) else 1)" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "timed out waiting for: $expr"; $S hub nodes; return 1
}

fly() { # fly [--land-after N]: two drones through node-1's gateway, replacing any before
  land
  (cd "$S1A" && exec uv run -q tools/mavlink-sim/sim.py --drones 2 --rate-hz 5 --target 127.0.0.1:14551 "$@") \
    > bin/sim.log 2>&1 &
}

say "fresh stack: TLS registry, OPA, hub, node-1, node-2"
$COMPOSE down -v 2>&1 | tail -1
make --no-print-directory up | tail -1
until_fleet "st('node-1') and st('node-2')" 60

say "release mavlink-gateway 1.0.0 and 1.1.0, built from S1.a $(git -C "$S1A" rev-parse --short HEAD)"
for v in 1.0.0 1.1.0; do
  [[ -d dist/mavlink-gateway-$v ]] || make --no-print-directory gateway-bundle VERSION=$v >/dev/null
  make --no-print-directory push VERSION=$v | tail -1
done

say "1. both nodes to 1.0.0"
$S hub set node-1 mavlink-gateway 1.0.0
$S hub set node-2 mavlink-gateway 1.0.0
until_fleet "st('node-1') == 'in_sync' and st('node-2') == 'in_sync'" 90
$S hub nodes

say "2. two drones take off through node-1; both nodes are told 1.1.0"
fly --land-after 45
until_fleet "armed('node-1')" 30
$S hub set node-1 mavlink-gateway 1.1.0
$S hub set node-2 mavlink-gateway 1.1.0
until_fleet "st('node-1') == 'held' and st('node-2') == 'in_sync' and run('node-2') == '1.1.0'" 60
$S hub nodes

say "3. an override cannot lift 'armed'"
$S hub set node-1 mavlink-gateway 1.1.0 -override "we need the fix now" -lift vehicle_armed
sleep 6
until_fleet "st('node-1') == 'held' and run('node-1') == '1.0.0'" 10
echo "  node-1 still held, still on 1.0.0"

say "4. the drones land"
until_fleet "st('node-1') == 'in_sync' and run('node-1') == '1.1.0'" 90
cat bin/sim.log | grep landed || true
$S hub nodes

say "5. the drones fly again, and go silent while armed"
fly
until_fleet "armed('node-1')" 30
$S hub set node-1 mavlink-gateway 1.0.0
until_fleet "st('node-1') == 'held' and 'is armed' in note('node-1')" 30
land
echo "  radio silence; waiting for the heartbeats to age out"
until_fleet "'was armed when last heard' in note('node-1')" 40
$S hub nodes
$S hub set node-1 mavlink-gateway 1.0.0 -override "lost link over the test range; rolling back the gateway to re-establish it" -lift vehicle_contact_lost_armed
until_fleet "st('node-1') == 'in_sync' and run('node-1') == '1.0.0'" 60
$S hub nodes

say "6. the policy engine goes down"
$COMPOSE stop opa 2>&1 | tail -1
if $S hub set node-2 mavlink-gateway 1.0.0; then echo "FAIL: set without a policy decision"; exit 1; fi
$COMPOSE start opa 2>&1 | tail -1

say "7. the audit log"
$S hub audit | grep -E "desired|rollout|chain"

say "D3 passed"
