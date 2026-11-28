#!/usr/bin/env bash
# D1 end to end on the Compose stack: node-1 installs mavlink-gateway 0.1.0,
# upgrades to 0.2.0, then refuses 0.3.0, which someone with write access to
# the registry signed with a key that is not the release key.
set -euo pipefail
cd "$(dirname "$0")/.."

say() { printf '\n== %s\n' "$*"; }

# wait_for EXPR SECONDS: until the Python expression over the status `s` is true
wait_for() {
  local expr=$1 secs=$2 i
  for ((i = 0; i < secs * 2; i++)); do
    if curl -fsS http://localhost:7071/status 2>/dev/null |
      python3 -I -c "import sys,json; s=json.load(sys.stdin); sys.exit(0 if ($expr) else 1)" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "timed out waiting for: $expr"; curl -fsS http://localhost:7071/status || true
  return 1
}

show() {
  curl -fsS http://localhost:7071/status | python3 -I -c "
import sys,json; s=json.load(sys.stdin); c=s.get('current') or {}; p=s['process']
print('  desired :', s['desired'])
print('  running :', c.get('name'), c.get('version'), c.get('digest','')[:19], 'commit', c.get('commit','')[:12])
print('  process : pid', p.get('pid'), 'running', p['running'], 'healthy', p['healthy'], 'restarts', p['restarts'])
print('  error   :', s.get('last_error') or '-')"
}

bundle() { # VERSION [KEY]
  local v=$1 key=${2:-keys/dev-cosign}
  if [[ ! -d dist/mavlink-gateway-$v ]]; then
    make --no-print-directory gateway-bundle VERSION="$v" KEY="$key" >/dev/null
  fi
  make --no-print-directory push VERSION="$v" KEY="$key" | tail -1
}

say "start the registry and node-1"
make --no-print-directory up | tail -1
wait_for "True" 30

say "release 0.1.0 and point node-1 at it"
bundle 0.1.0
make --no-print-directory want VERSION=0.1.0 >/dev/null
wait_for "(s.get('current') or {}).get('version') == '0.1.0' and s['process']['healthy']" 60
show

say "release 0.2.0: node-1 upgrades itself"
bundle 0.2.0
make --no-print-directory want VERSION=0.2.0 >/dev/null
wait_for "(s.get('current') or {}).get('version') == '0.2.0' and s['process']['healthy']" 60
show

say "0.3.0 signed by a key that is not the release key, pushed straight to the registry"
mkdir -p bin/forger
[[ -f bin/forger/cosign.key ]] || COSIGN_PASSWORD= cosign generate-key-pair --output-key-prefix bin/forger/cosign >/dev/null 2>&1
rm -rf dist/mavlink-gateway-0.3.0
make --no-print-directory gateway-bundle VERSION=0.3.0 KEY=bin/forger/cosign >/dev/null
make --no-print-directory push VERSION=0.3.0 KEY=bin/forger/cosign | tail -1
make --no-print-directory want VERSION=0.3.0 >/dev/null
wait_for "'another key' in (s.get('last_error') or '') and (s.get('current') or {}).get('version') == '0.2.0'" 60
show

say "D1 passed: installed, upgraded, and refused a forgery while 0.2.0 kept running"
