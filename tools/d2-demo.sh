#!/usr/bin/env bash
# D2 end to end on the Compose stack: a TLS registry, the hub, two nodes.
#   1. both nodes enrol and are assigned mavlink-gateway 0.1.0
#   2. node-1 alone is moved to 0.2.0
#   3. the hub refuses 0.3.0, signed by a key that is not the release key
#   4. node-1's certificate cannot report as node-2
#   5. the hub goes down: nodes keep running, and a restarted node keeps its assignment
#   6. a silent node goes stale
#   7. the audit log tells the story, chain verified
# Run it with `make d2-demo`, which sets ZOT_IMAGE.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZOT_IMAGE:?run this with make d2-demo}"
S=bin/s1apo
COMPOSE="docker compose -f deploy/compose.yaml"

say() { printf '\n== %s\n' "$*"; }

# until_fleet EXPR SECONDS: until the Python expression holds over the fleet;
# st(id) is a node's state and run(id) the version it reports running
until_fleet() {
  local expr=$1 secs=$2 i
  for ((i = 0; i < secs; i++)); do
    if $S hub nodes -json 2>/dev/null | python3 -I -c "
import sys,json
n={x['id']:x for x in json.load(sys.stdin)}
def run(i): r=(n.get(i) or {}).get('reported') or {}; return (r.get('current') or {}).get('version')
def st(i): return (n.get(i) or {}).get('state')
sys.exit(0 if ($expr) else 1)" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "timed out waiting for: $expr"; $S hub nodes; return 1
}

say "start: TLS registry, hub, node-1, node-2"
make --no-print-directory up | tail -1
until_fleet "st('node-1') and st('node-2')" 60
$S hub nodes

say "publish 0.1.0 and 0.2.0 (release key), and 0.3.0 (another key)"
for v in 0.1.0 0.2.0; do
  [[ -d dist/mavlink-gateway-$v ]] || make --no-print-directory gateway-bundle VERSION=$v >/dev/null
  make --no-print-directory push VERSION=$v | tail -1
done
mkdir -p bin/forger
[[ -f bin/forger/cosign.key ]] || COSIGN_PASSWORD= cosign generate-key-pair --output-key-prefix bin/forger/cosign >/dev/null 2>&1
[[ -d dist/mavlink-gateway-0.3.0 ]] || make --no-print-directory gateway-bundle VERSION=0.3.0 KEY=bin/forger/cosign >/dev/null
make --no-print-directory push VERSION=0.3.0 KEY=bin/forger/cosign | tail -1

say "1. assign both nodes 0.1.0"
$S hub set node-1 mavlink-gateway 0.1.0
$S hub set node-2 mavlink-gateway 0.1.0
until_fleet "st('node-1') == 'in_sync' and st('node-2') == 'in_sync'" 60
$S hub nodes

say "2. move node-1 alone to 0.2.0"
$S hub set node-1 mavlink-gateway 0.2.0
until_fleet "st('node-1') == 'in_sync' and run('node-1') == '0.2.0' and run('node-2') == '0.1.0'" 60
$S hub nodes

say "3. try to assign 0.3.0, signed by another key"
if $S hub set node-2 mavlink-gateway 0.3.0; then echo "FAIL: the hub assigned a forged release"; exit 1; fi

say "4. node-1's certificate reports as node-2"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert pki/ca.pem --cert pki/node-1.pem --key pki/node-1.key \
  -H 'Content-Type: application/json' -d '{"node":"node-2"}' https://localhost:7443/v1/checkin)
echo "  hub answered $code"
[[ $code == 403 ]] || { echo "FAIL: expected 403"; exit 1; }

say "5. the hub goes down"
$COMPOSE stop hub 2>&1 | tail -1
sleep 6
curl -fsS localhost:7071/status | python3 -I -c "import sys,json;s=json.load(sys.stdin);print('  node-1 runs',s['current']['version'],'| running',s['process']['running'],'| hub error:',s['hub_error'][:60])"
$COMPOSE restart node-1 2>&1 | tail -1
sleep 4
curl -fsS localhost:7071/status | python3 -I -c "import sys,json;s=json.load(sys.stdin);print('  restarted node-1 runs',s['current']['version'],'| pinned',s['pinned'][:19],'| running',s['process']['running'])"
$COMPOSE start hub 2>&1 | tail -1
until_fleet "st('node-1') == 'in_sync' and st('node-2') == 'in_sync'" 60

say "6. node-2 stops checking in"
$COMPOSE stop node-2 2>&1 | tail -1
until_fleet "st('node-2') == 'stale'" 60
$S hub nodes
$COMPOSE start node-2 2>&1 | tail -1
until_fleet "st('node-2') == 'in_sync'" 60

say "7. the audit log"
$S hub audit

say "D2 passed"
