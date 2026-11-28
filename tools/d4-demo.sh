#!/usr/bin/env bash
# D4 end to end: health checks, automatic rollback, and an air-gap transfer.
#
#   1. both nodes run mavlink-gateway 1.0.0; node-1 moves to 1.1.0 and passes probation
#   2. node-1 is told 1.2.0, a build that crashes: it rolls back to 1.1.0 by itself
#   3. node-2 is told 1.3.0, a build that runs but never answers its health check:
#      it rolls back to 1.0.0
#   4. node-1 restarts and does not try 1.2.0 again
#   5. 1.0.0 and 1.1.0 are exported to a file, carried to site B's registry and
#      imported: same digests; a tampered copy is refused
#   6. the audit log
#
# 1.2.0 and 1.3.0 are tools/badgw, deliberately bad stand-ins, not S1.a's
# gateway. Like d3-demo it starts from a FRESH stack (`docker compose down -v`
# removes this stack's own volumes only). Run it with `make d4-demo`.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZOT_IMAGE:?run this with make d4-demo}"
S=bin/s1apo
COMPOSE="docker compose -f deploy/compose.yaml"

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
def note(i): return (n.get(i) or {}).get('note') or ''
sys.exit(0 if ($expr) else 1)" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "timed out waiting for: $expr"; $S hub nodes; return 1
}

say "fresh stack: registry, site B's registry, OPA, hub, node-1, node-2"
$COMPOSE down -v 2>&1 | tail -1
make --no-print-directory up | tail -1
until_fleet "st('node-1') and st('node-2')" 60

say "publish 1.0.0 and 1.1.0 (S1.a's gateway), 1.2.0 (crashes) and 1.3.0 (deaf)"
for v in 1.0.0 1.1.0; do
  [[ -d dist/mavlink-gateway-$v ]] || make --no-print-directory gateway-bundle VERSION=$v >/dev/null
done
[[ -d dist/mavlink-gateway-1.2.0 ]] || make --no-print-directory bad-bundle VERSION=1.2.0 MODE=crash >/dev/null
[[ -d dist/mavlink-gateway-1.3.0 ]] || make --no-print-directory bad-bundle VERSION=1.3.0 MODE=deaf >/dev/null
for v in 1.0.0 1.1.0 1.2.0 1.3.0; do make --no-print-directory push VERSION=$v | tail -1; done

say "1. both nodes to 1.0.0, then node-1 to 1.1.0 (15 s probation each)"
$S hub set node-1 mavlink-gateway 1.0.0
$S hub set node-2 mavlink-gateway 1.0.0
until_fleet "st('node-1') == 'in_sync' and st('node-2') == 'in_sync'" 90
$S hub set node-1 mavlink-gateway 1.1.0
until_fleet "st('node-1') == 'in_sync' and run('node-1') == '1.1.0'" 90
$S hub nodes

say "2. node-1 to 1.2.0, which crashes"
$S hub set node-1 mavlink-gateway 1.2.0
until_fleet "st('node-1') == 'rolled_back' and run('node-1') == '1.1.0'" 90
$S hub nodes

say "3. node-2 to 1.3.0, which runs but never answers its health check"
$S hub set node-2 mavlink-gateway 1.3.0
until_fleet "st('node-2') == 'rolled_back' and run('node-2') == '1.0.0'" 90
$S hub nodes

say "4. node-1 restarts: it does not try 1.2.0 again"
$COMPOSE restart node-1 2>&1 | tail -1
sleep 12
until_fleet "st('node-1') == 'rolled_back' and run('node-1') == '1.1.0'" 30
curl -fsS localhost:7071/status | python3 -I -c "
import sys,json; s=json.load(sys.stdin)
print('  node-1 runs', s['current']['version'], '| refused', len(s['refused']), 'digest(s) | running', s['process']['running'])"

say "5. across the air gap: export from this site, import at site B"
rm -f bin/transfer.tar bin/transfer-tampered.tar
$S export -key keys/dev-cosign.pub -registry localhost:5050 -ca pki/ca.pem -out bin/transfer.tar \
  mavlink-gateway@1.0.0 mavlink-gateway@1.1.0
echo "  (carried across by hand)"
$S import -key keys/dev-cosign.pub -registry localhost:5051 -ca pki/ca.pem bin/transfer.tar
for v in 1.0.0 1.1.0; do
  a=$($S pull -key keys/dev-cosign.pub -ca pki/ca.pem localhost:5050/s1apo/mavlink-gateway:$v bin/pull-a-$v | sed 's/.*@\(sha256:[0-9a-f]*\).*/\1/')
  b=$($S pull -key keys/dev-cosign.pub -ca pki/ca.pem localhost:5051/s1apo/mavlink-gateway:$v bin/pull-b-$v | sed 's/.*@\(sha256:[0-9a-f]*\).*/\1/')
  [[ $a == "$b" ]] || { echo "FAIL: $v differs: $a vs $b"; exit 1; }
  echo "  $v: site A and site B both hold $a"
  rm -r bin/pull-a-$v bin/pull-b-$v
done
python3 -I - <<'PY'
import tarfile, io
src = tarfile.open("bin/transfer.tar")
dst = tarfile.open("bin/transfer-tampered.tar", "w", format=tarfile.PAX_FORMAT)
for m in src.getmembers():
    data = src.extractfile(m).read()
    if "/files/mavlink-gateway-linux-amd64" in m.name and "1.1.0" in m.name:
        data = data[:4096] + bytes([data[4096] ^ 1]) + data[4097:]
    dst.addfile(m, io.BytesIO(data))
dst.close()
PY
echo "  a copy with one bit of 1.1.0's binary flipped:"
if $S import -key keys/dev-cosign.pub -registry localhost:5051 -ca pki/ca.pem bin/transfer-tampered.tar; then
  echo "FAIL: imported a tampered transfer"; exit 1
fi

say "6. the audit log"
$S hub audit | grep -E "rolled_back|desired.set|chain"

say "D4 passed"
