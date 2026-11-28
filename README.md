# S.1apo

S.1apo is the delivery layer for Samanvaya. It gets every piece of software and
every model onto every node — ground stations, Raspberry Pi and Jetson edge
devices, the S2 server — and keeps it there. It works on sites with no internet
and on nodes that are only sometimes connected.

It deploys both [S1.a](https://github.com/veerendra-saraswathi/S1.a) and S2, so
it lives in its own repository.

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

**D0 and D1 are done.**

- **D0:** release manifest v1 is frozen in [`contracts/release/v1`](contracts/release/v1/README.md), with 62 conformance cases. `s1apo bundle` packages S1.a's gateway for linux/arm64 and amd64. It reads os, arch and commit from each binary and writes an SPDX SBOM. `cosign` signs offline, and `s1apo verify` checks the bundle with the Go standard library alone.
- **D1:** a bundle travels as one OCI artifact (`application/vnd.s1apo.release.v1+json`, one layer per file) through a Zot registry. `s1apo push` and `pull` speak the registry API directly, so a node needs no registry tool. A version is published once; pushing other content under it is refused.
- **The agent** (`s1apo-agent`) pulls into staging, verifies the bundle, installs it under `releases/`, swaps the `current` symlink, supervises the process, and reports at `/status`. It refuses a bundle signed by another key and keeps what runs. When the registry is down, it runs the installed release from disk, re-verifying it first.

```
make test             # Go tests (incl. an in-memory registry) + schema cases
make dev-keys         # unencrypted development key (never for a real release)
make gateway-bundle   # build, bundle, sign and verify S1.a's gateway
make d1-demo          # Zot + node-1: install 0.1.0, upgrade to 0.2.0, refuse a forged 0.3.0
make status           # what node-1 runs;  make down  stops the stack
```

The registry listens on `localhost:5050`, because on macOS port 5000 is the AirPlay receiver. The node image is `FROM scratch`: the agent and the release public key only, 17.7 MB.

For a real release, run `make keys` (cosign asks for a password), then `make gateway-bundle KEY=keys/release`.

**Known limits of D1:**

- The registry runs over plain HTTP, allowed only to `localhost` names; TLS comes with D2.
- Nodes read their desired release from a file until the hub sets it (D2).
- There are no constraints yet (D3).
- A failing release is restarted with back-off, not rolled back (D4).

D2 is next: the hub, which holds the desired state and reconciles nodes against it.
