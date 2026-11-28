# S.1apo

S.1apo is the delivery layer for Samanvaya. It gets every piece of software and
every model onto every node — ground stations, Raspberry Pi and Jetson edge
devices, the S2 server — and keeps it there. It works on sites with no internet
and on nodes that are only sometimes connected.

It deploys both [S1.a](https://github.com/veerendra-saraswathi/S1.a) and S2, so
it lives in its own repository.

It is for civilian use only, under the rules in S1.a's
[Civilian use](https://github.com/veerendra-saraswathi/S1.a#civilian-use) section. It
delivers software to nodes; it never sends a command to a vehicle, and it will not
upgrade a node while a drone linked to it is armed.

## What it does

1. **Package once, verify everywhere.** A release is one sealed bundle: binaries,
   container images, ML models and config, with an SBOM, a signature and a hash.
   A node will not run anything it cannot verify.
2. **Declare, don't push.** You state which release each node should run. Each
   node pulls it, installs it and reports back. The hub keeps comparing what
   should run with what does run.
3. **Respect constraints.** An upgrade goes ahead only when its rules pass:
   - no drone linked to the node is airborne
   - it is inside the maintenance window
   - the gateway's telemetry contract matches S2's
   - the security scan is clean
   - a human has approved it
4. **Roll back on its own.** If health checks fail after an install, the node
   returns to its last good release.
5. **Work disconnected.** A bundle can be exported to a file, carried across an
   air gap, imported and verified on the far side.
6. **Show the truth.** Which version runs where, what drifted, who approved it,
   and what evidence it shipped with.

## Architecture

```
  S1.a / S2 CI ──build records──▶  1. Bundler (CLI)        SBOM, scan, sign, manifest
                                          │
                                          ▼
                                   2. OCI registry (Zot)   ──export──▶ air-gapped site
                                          │                            import → verify
  S2 ontology  ◀─Node/Release/───  3. Hub                              local registry + hub
  S2 telemetry ──"airborne?"────▶     desired state · planner
                                      constraints (Rego) · approval · audit
                                          │  mTLS, the node pulls
                      ┌───────────────────┼───────────────────┐
                      ▼                   ▼                   ▼
                 4. Agent            4. Agent            4. Agent
                 ground station      Pi / Jetson         S2 server
                 verify → install → health check → commit, or roll back → report
```

The release manifest will be frozen as a versioned JSON Schema, in the same
style as telemetry contract v1.

## Tech stack

| Part | Choice |
|---|---|
| Hub and agent | Go, one static binary each (arm64 for the Pi) |
| Registry | Zot |
| Moving artifacts | ORAS |
| Signing | cosign with keys you hold (keyless mode needs the internet) |
| SBOM and scanning | syft and grype |
| Provenance | in-toto / SLSA attestations, linked to S2 build records |
| Constraints | OPA (Rego), embedded in Go |
| State | Postgres |
| Node transport | HTTPS + mTLS, polled by the agent |
| How nodes install | systemd units and Docker Compose first; k3s/Helm later |
| OS A/B updates | RAUC, later, on real hardware |

## Milestones

| | Delivers | Done when |
|---|---|---|
| D0 | Scaffold, release manifest v1 schema with test cases, `bundle` CLI for S1.a's gateway | A signed bundle whose signature checks out offline |
| D1 | Zot in Compose; agent in a container acting as a node | The agent pulls, checks and installs the gateway, then reports its version |
| D2 | Hub with desired state and reconcile | Changing desired state upgrades the node by itself |
| D3 | Rego constraints: airborne, maintenance window, contract match | An upgrade is refused while a SITL drone flies, and goes ahead after it lands |
| D4 | Health check, automatic rollback, export and import across an air gap | A broken release rolls back; a bundle moves by file into a second registry |
| D5 | S2 integration: Node, Release and Deployment objects; Approvals queue | The Workshop shows what runs where |

## Status

**D0 to D5 are done.** The delivery layer works on its own and joined to S2.

- **D0, the bundle:** release manifest v1 is frozen in [`contracts/release/v1`](contracts/release/v1/README.md), with 62 cases. `s1apo bundle` reads os, arch and commit from each binary and writes an SPDX SBOM. `cosign` signs offline, and `s1apo verify` checks the bundle with the Go standard library alone.
- **D1, registry and agent:** a bundle travels as one OCI artifact through Zot. `s1apo push` and `pull` speak the registry API directly. A version is published once. The agent pulls into staging and verifies before installing. It swaps the `current` symlink, supervises the process, and runs its installed release from disk when the registry is down.
- **D2, the hub:** `s1apo-hub` holds what every node should run. When an operator runs `s1apo hub set node-1 mavlink-gateway 0.2.0`, the hub pulls that release, verifies its signature, and checks it has a binary for node-1's os/arch. Then it pins the digest. Nodes check in over mutual TLS: their status goes in, their assignment (ref plus digest) comes back. A node refuses a tag that resolves to anything but the pinned digest. It keeps its last assignment on disk, so it carries on when the hub is down. `s1apo hub nodes` shows each node's state: unassigned, updating, in_sync, unhealthy, refused or stale.
- **D3, the rollout policy:** an operator's desired release reaches a node only when [`policies/s1apo/rollout.rego`](policies/s1apo/rollout.rego), served by OPA, has nothing to deny or hold. The hub asks when the release is set and on every check-in until it lands.
  - **Deny** (never): a contract the site doesn't serve, a dirty build in production, a missing build record where one is required.
  - **Hold** (not yet): a vehicle armed; a vehicle silent since it was last heard armed; vehicle state unknown; outside the maintenance window.
  - **Overrides:** an operator can lift the last three holds with a recorded reason (`s1apo hub set … -override "why" -lift code`). Nothing lifts "armed".
  - **Where the facts come from:** S1.a's gateway on each node (`-status-addr`, `GET /vehicles`). That's the freshest source and needs no link to S2.
  - **Two layers:** the agent also refuses to stop its gateway while it reports an armed vehicle, whatever the hub decided.
  - **Fail closed:** if OPA is unreachable, nothing can be set and nothing is released.
- **D4, health, rollback and the air gap:**
  - **Probation:** after every switch the new release is on probation (`-probation`, 15 s in the demo). It must stay up and, at the end, answer its health check (`-health-url`; for the gateway, its own `/vehicles`).
  - **Rollback:** if it exits or stays unhealthy, the node goes back to the release before it, re-verified from disk. It refuses the bad digest for good, persisted, so a restarted node doesn't retry it, and the hub shows the node as `rolled_back`, with the reason. With nothing to go back to, the bad release is stopped. Each node keeps its current and previous releases and prunes the rest.
  - **Air gap:** `s1apo export` writes chosen releases to one tar, verified first. `s1apo import` unpacks it at another site, taking only regular files at bundle paths, checks every signature again, pushes, and checks that each release lands with the digest it had at the source.
- **D5, joined to S2:** the [`s2/`](s2) folder holds what S.1apo gives S2. The `fleet-delivery` ontology pack adds three object types, `DeliveryNode`, `DeliveryRelease` and `HubAuditAnchor`, and their actions. A small policy says who may run each action.
  - **Requests and approval:** a person files `requestRollout` in S2, and a different person approves it in the Approvals queue (S2's four-eyes rule). The hub, with `-require-s2-approval`, refuses its own `hub set` and takes desired state only from approved requests. It polls for them, so every connection goes out from the hub.
  - **The hub still checks:** it verifies each approved release and applies the rollout policy. An approved forgery is still refused, and the reason appears on the node in S2.
  - **What a request waits for:** for each node the hub takes only the newest approved request it hasn't taken. Older ones are superseded, so a hub that starts with no memory of S2 goes straight to what was last approved. A request also waits, rather than being used up, while its node hasn't checked in or its release isn't in the registry yet. A wait is a missing release, an unreachable registry or an unreachable policy engine, not a verdict.
  - **Idempotency keys:** every key to S2 carries the hub state's random instance id. A retry is the same request, but a new hub can't have S2 replay an old hub's executions as its own.
  - **What S2 sees:** the hub reports each node's state when it changes, registers the releases it delivers, and anchors its audit head (`anchorAudit`) in S2's own hash-chained audit.
  - **Hub-only actions:** only the `delivery-hub` role may run them, and only the hub's service account holds it. The hub may not request or approve a rollout.
  - **The Workshop:** its Explorer, Approvals and Audit pages show all of this. No new Workshop code was needed.
- **Identity and audit:** every connection is TLS 1.3 with certificates from one CA, and the certificate says what the caller is (`server`, `node` or `operator`). A node can report only for itself; only an operator can change desired state; the registry serves TLS. Every change goes to a hash-chained audit log, which the hub re-verifies before it appends and whenever it is read.

```
make test             # Go tests (in-memory registry, real mTLS, two agents) + schema cases
make dev-keys         # unencrypted development signing key (never for a real release)
make gateway-bundle   # build, bundle, sign and verify S1.a's gateway
make d2-demo          # registry + hub + 2 nodes: assign, upgrade one, refuse a forgery,
                      # refuse impersonation, survive the hub going down, spot a stale node
make d3-demo          # + OPA and simulated drones: an upgrade held while they fly, released
                      # when they land; armed can't be overridden; silent-while-armed can
make d4-demo          # + a crashing and a deaf build: both roll back by themselves; releases
                      # cross to site B's registry by file, same digests; a tampered copy fails
make test-policy      # the rollout policy: 22 opa tests, strict check, format
make nodes | audit    # the fleet, and its audit log
make set NODE=node-1 VERSION=0.2.0
make down             # stop the stack; state is kept
```

The whole stack (registry, OPA, hub, two nodes) runs in about 105 MiB of memory, from one `FROM scratch` image plus Zot and OPA (the 1.20.2 image S2 already uses). The registry listens on `localhost:5050`, because on macOS port 5000 is the AirPlay receiver.

**Known limits of D2:**

- **Hub state is files, not Postgres:** `nodes.json` plus `audit.jsonl`. One hub per site needs no database, and this avoids one for now; Postgres comes with S2 integration (D5).
- **The dev CA's key is a file, and the dev key files are readable inside the containers.** A deployment keeps the CA offline and issues certificates at enrolment.
- **Any certificate the CA signs as a node can enrol.** There is no enrolment approval yet.
- **The registry accepts anonymous pushes.** Signatures protect the nodes, but registry auth is still to come.
- **The audit chain shows tampering but cannot stop a full rewrite.** Its head hash should be recorded somewhere the hub's host cannot write (D5).
- **The hub checks a release against the node's facts only on check-in** (every 5 s in the demo). A drone that arms in between is caught by the node's own interlock.
- **The maintenance window is in UTC.** The site's contracts are declared in `deploy/site.json`, not read from S2.
- **Without `-health-url`, probation only proves the process didn't exit.** A slow starter can look healthy, so set one, and a probation of tens of seconds.
- **An import that finds a digest mismatch has already pushed the bundle.** It is signed and verified, but the import reports failure, and the operator should not use it.
- **The transfer file itself is not signed.** Every bundle in it is, and nothing else in it is accepted.

**Known limits of D5:**

- **S2 copies:** the delivery policy is copied into S2's policies by `make s2-install`, as S1.a does with its build gate, so it is untracked in S2.
- **S2 dev users:** the demo drives S2 as its dev users (`tools/s2.py`). People would use the Workshop.
- **Polling:** the hub polls S2 every `-s2-interval`. A push through S2's outbox would need the action executor to present a client certificate.
- **No links:** `DeliveryRelease` is not yet linked to S1.a's `SoftwareBuild`. The build record is a property.
- **Subject ids:** the hub's audit names S2 requesters and approvers by their subject ids (UUIDs), as S2's own audit does, not by username.
