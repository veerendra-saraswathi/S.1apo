# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml==6.0.2"]
# ///
"""S.1apo's side of S2, as S2's dev users (password grant, as S1.a's seed does).

    uv run tools/s2.py install                       apply s2/ontologies/fleet-delivery as admin
    uv run tools/s2.py request node-1 mavlink-gateway@1.1.0 "why"   as operator; prints the execution id
    uv run tools/s2.py approve EXECUTION_ID          as approver (a different person: four-eyes)
    uv run tools/s2.py pending                       the approval queue's rollout requests
    uv run tools/s2.py nodes                         DeliveryNode objects as S2 holds them
    uv run tools/s2.py anchor HUB_ID                 the hub's audit head as S2 holds it
    uv run tools/s2.py verify-audit                  S2's own audit chain, as auditor

Development users only (admin/admin-dev and so on). In a real deployment people use
the Workshop: Approvals for the queue, Explorer for the objects.
"""

from __future__ import annotations

import json
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

API = "http://localhost:8000"
TOKEN_URL = "http://localhost:8080/realms/s2/protocol/openid-connect/token"
PACK = pathlib.Path(__file__).resolve().parent.parent / "s2" / "ontologies" / "fleet-delivery" / "pack.yaml"


def token(user: str) -> str:
    data = urllib.parse.urlencode(
        {"grant_type": "password", "client_id": "s2-cli", "username": user, "password": f"{user}-dev"}
    ).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=data), timeout=15) as r:
        return json.load(r)["access_token"]


def call(user: str, method: str, path: str, body: object | None = None) -> tuple[int, object]:
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode())
    req.add_header("Authorization", "Bearer " + token(user))
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main() -> None:
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "install":
        code, out = call("admin", "POST", "/v1/ontology/packs:apply", yaml.safe_load(PACK.read_text()))
        print(code, json.dumps(out)[:400])
        sys.exit(code != 200)
    if cmd == "request":
        node, release, reason = args
        code, out = call("operator", "POST", "/v1/actions/requestRollout/apply",
                         {"parameters": {"nodeId": node, "release": release, "reason": reason}})
        if code not in (200, 202):
            sys.exit(f"{code} {out}")
        print(out["id"], out["status"])
        return
    if cmd == "approve":
        code, out = call("approver", "POST", f"/v1/action-executions/{args[0]}/approve")
        print(code, out.get("status"), out.get("error") or "")
        sys.exit(code != 200)
    if cmd == "pending":
        _, out = call("approver", "GET", "/v1/action-executions?status=pending_approval&action=requestRollout")
        for e in out:
            print(e["id"], e["parameters"])
        return
    if cmd == "nodes":
        _, out = call("operator", "GET", "/v1/objects/DeliveryNode")
        for o in out:
            p = o["properties"]
            key = o.get("primary_key") or p.get("nodeId") or "?"
            print(f"  {key:8} {str(p.get('state')):12} running {p.get('running') or '-':24} "
                  f"desired {p.get('desired') or '-':24} {p.get('stateNote') or ''}")
        return
    if cmd == "verify-audit":
        code, out = call("auditor", "GET", "/v1/audit/verify")
        print(code, json.dumps(out)[:300])
        sys.exit(code != 200)
    if cmd == "anchor":
        code, out = call("operator", "GET", f"/v1/objects/HubAuditAnchor/{args[0]}")
        if code != 200:
            sys.exit(f"{code} {out}")
        p = out["properties"]
        print(json.dumps({"seq": p.get("seq"), "head": p.get("head"), "anchoredAt": p.get("anchoredAt")}))
        return
    sys.exit(__doc__)


if __name__ == "__main__":
    main()
