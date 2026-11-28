#!/usr/bin/env bash
# D5 end to end: the hub joined to S2.
#
#   1. S2's side: the hub's Keycloak client, the delivery policy, the pack
#   2. the hub refuses `hub set`: desired state comes only from S2
#   3. an operator requests 1.0.0 for both nodes in S2; it waits in Approvals
#   4. an approver (a different person) approves; the hub delivers; S2 shows it
#   5. node-1 to 1.1.0 the same way
#   6. an approved request for a forged release: the hub still refuses, and S2 says why
#   7. the hub's audit head is anchored in S2, and S2's own chain verifies
#
# Needs S2 running from ../S2 (make up there). Starts this stack FRESH
# (`docker compose down -v` removes this stack's own volumes only). S2 keeps
# what it records: on a second run the new hub goes straight to each node's
# newest approved request from the last run, and the steps below start from
# there. Run it with `make d5-demo`.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZOT_IMAGE:?run this with make d5-demo}"
S=bin/s1apo
S2_DIR=${S2_DIR:-../S2}
COMPOSE="docker compose -f deploy/compose.yaml -f deploy/compose.s2.yaml"
S2PY="uv run -q tools/s2.py"

say() { printf '\n== %s\n' "$*"; }

until_fleet() {
  local expr=$1 secs=$2 i
  for ((i = 0; i < secs; i++)); do
    if $S hub nodes -json 2>/dev/null | python3 -I -c "
import sys,json
n={x['id']:x for x in json.load(sys.stdin)}
def rep(i): return (n.get(i) or {}).get('reported') or {}
def run(i): return (rep(i).get('current') or {}).get('version')
def st(i): return (n.get(i) or {}).get('state')
def want(i): return ((n.get(i) or {}).get('desired') or {}).get('version')
sys.exit(0 if ($expr) else 1)" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "timed out waiting for: $expr"; $S hub nodes; return 1
}

# until_s2 NODE PYTHON-EXPR SECONDS, over p, the node's properties in S2
until_s2() {
  local node=$1 expr=$2 secs=$3 i
  for ((i = 0; i < secs; i++)); do
    if $S2PY nodes 2>/dev/null | grep -E "^  $node " | python3 -I -c "
import sys; line=sys.stdin.read(); sys.exit(0 if ($expr) else 1)" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "timed out waiting in S2 for $node: $expr"; $S2PY nodes; return 1
}

curl -fsS -o /dev/null localhost:8000/healthz 2>/dev/null || curl -fsS -o /dev/null localhost:8000/health || {
  echo "S2 is not answering on localhost:8000: cd $S2_DIR && make up"; exit 1; }

say "1. S2's side: the hub's client, the delivery policy, the fleet-delivery pack"
make --no-print-directory -C "$S2_DIR" dev-s1apo-client 2>&1 | tail -1
make --no-print-directory s2-install 2>&1 | tail -1

say "a fresh S.1apo stack, joined to S2"
$COMPOSE down -v 2>&1 | tail -1
make --no-print-directory up-s2 | tail -1
until_fleet "st('node-1') and st('node-2')" 60
until_s2 node-1 "'node-1' in line" 60
until_s2 node-2 "'node-2' in line" 60
for v in 1.0.0 1.1.0; do
  [[ -d dist/mavlink-gateway-$v ]] || make --no-print-directory gateway-bundle VERSION=$v >/dev/null
  make --no-print-directory push VERSION=$v | tail -1
done
mkdir -p bin/forger
[[ -f bin/forger/cosign.key ]] || COSIGN_PASSWORD= cosign generate-key-pair --output-key-prefix bin/forger/cosign >/dev/null 2>&1
[[ -d dist/mavlink-gateway-0.3.0 ]] || make --no-print-directory gateway-bundle VERSION=0.3.0 KEY=bin/forger/cosign >/dev/null
make --no-print-directory push VERSION=0.3.0 KEY=bin/forger/cosign | tail -1
sleep 12  # a hub new to S2 takes each node's newest earlier approval, if any, once its release is here
$S2PY nodes

say "2. the hub's own CLI can no longer set desired state"
if $S hub set node-1 mavlink-gateway 1.0.0; then echo "FAIL: hub set worked"; exit 1; fi

say "3. operator requests 1.0.0 for both nodes, in S2"
before=$($S hub nodes -json | python3 -I -c "import sys,json;print(sorted((n['id'],(n.get('desired') or {}).get('version')) for n in json.load(sys.stdin)))")
r1=$($S2PY request node-1 mavlink-gateway@1.0.0 "first install of the gateway on node-1" | cut -d' ' -f1)
r2=$($S2PY request node-2 mavlink-gateway@1.0.0 "first install of the gateway on node-2" | cut -d' ' -f1)
$S2PY pending
sleep 8
now=$($S hub nodes -json | python3 -I -c "import sys,json;print(sorted((n['id'],(n.get('desired') or {}).get('version')) for n in json.load(sys.stdin)))")
[[ $now == "$before" ]] || { echo "FAIL: desired state changed before approval: $before -> $now"; exit 1; }
echo "  nothing changed while the requests wait for approval: $now"

say "4. approver approves both; the hub delivers"
$S2PY approve "$r1"
$S2PY approve "$r2"
until_fleet "st('node-1') == 'in_sync' and st('node-2') == 'in_sync'" 120
until_s2 node-1 "'IN_SYNC' in line and 'running mavlink-gateway@1.0.0' in line" 60
until_s2 node-2 "'IN_SYNC' in line" 60
$S2PY nodes

say "5. node-1 to 1.1.0, the same way"
r3=$($S2PY request node-1 mavlink-gateway@1.1.0 "move node-1 to 1.1.0 (vehicle status endpoint)" | cut -d' ' -f1)
$S2PY approve "$r3"
until_fleet "st('node-1') == 'in_sync' and run('node-1') == '1.1.0'" 120
until_s2 node-1 "'running mavlink-gateway@1.1.0' in line" 60
$S2PY nodes

say "6. an approved request for 0.3.0, signed by another key"
r4=$($S2PY request node-2 mavlink-gateway@0.3.0 "someone pushed this; it looks legitimate" | cut -d' ' -f1)
$S2PY approve "$r4"
until_s2 node-2 "'refused by the hub' in line and 'another key' in line" 60
until_fleet "run('node-2') == '1.0.0'" 5
$S2PY nodes

say "7. the hub's audit head, in S2"
sleep 7
hub=$($S hub audit -json | python3 -I -c "import sys,json;d=json.load(sys.stdin);print(d['seq'],d['head'])")
s2=$($S2PY anchor hub-1 | python3 -I -c "import sys,json;d=json.load(sys.stdin);print(d['seq'],d['head'])")
echo "  hub:  $hub"
echo "  in S2: $s2"
[[ ${s2%% *} -le ${hub%% *} ]] || { echo "FAIL: S2 holds a later head than the hub"; exit 1; }
$S2PY verify-audit
$S hub audit | grep -E "s2:|desired.refused|chain" | tail -8

say "D5 passed"
