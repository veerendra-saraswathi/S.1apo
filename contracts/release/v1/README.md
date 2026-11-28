# Release manifest v1

**Frozen 2026-11-29.** `manifest.json` sits at the root of every release bundle. It says
what the release holds and where it came from. It says nothing about where or how to
install it: that belongs to deployment, which comes in D1 and D2.

| File | What it holds |
|---|---|
| [`manifest.schema.json`](manifest.schema.json) | The manifest, as JSON Schema 2020-12 |
| [`cases.json`](cases.json) | Conformance cases: manifests, each valid or not, with the reason |

S.1apo's implementation is `internal/manifest`. Its test, and `tests/test_schema.py`, hold
the Go code and the schema to every case. A reader in another repository (S2, at D5) pins
a copy of this directory and runs the same cases.

## The bundle

```
manifest.json            this contract
manifest.sigstore.json   signature over manifest.json's exact bytes (Sigstore bundle v0.3)
files/<artifact>         every artifact, one level deep
sbom/<artifact>.spdx.json
```

A bundle is valid only when all of these hold:

- the signature checks against the release public key
- the manifest is valid
- every listed file is present and is a regular file (never a link) with its size and hash
- nothing unlisted is present

The signature is checked first, so no unsigned byte is ever read as a manifest.

## Fields

| Field | Required | Rule |
|---|---|---|
| `schema` | yes | `s1apo.release/v1` |
| `name` | yes | the component: `[a-z][a-z0-9-]{0,62}` |
| `version` | yes | SemVer 2.0.0 without build metadata; prerelease allowed |
| `created` | yes | RFC 3339 in UTC with `Z`, seconds, at most six fractional digits; a real instant |
| `source.repo` | yes | `https://` URL, no credentials, query or fragment |
| `source.commit` | yes | 40 lowercase hex characters |
| `source.dirty` | yes | `true` when built from uncommitted changes; a gate may refuse it |
| `build_record` | no | the S2 build record the release was cleared under, `BLD-…` |
| `requires.contracts` | no | contracts the release speaks, `family/vN`, no repeats |
| `artifacts` | yes, ≥ 1 | see below |

Each artifact:

| Field | Required | Rule |
|---|---|---|
| `name` | yes | what it is called once installed |
| `kind` | yes | `binary`, `image`, `model` or `config` |
| `path` | yes | `files/<name>`, one level, so no path can leave the bundle |
| `os`, `arch` | binary and image only | `linux`/`darwin`; `amd64`/`arm64`/`arm` |
| `size`, `sha256` | yes | bytes, and lowercase hex SHA-256 |
| `sbom`, `sbom_sha256` | together or not at all | an SPDX 2.3 JSON file under `sbom/` |

Rules the schema cannot express (marked `"schema": "form-only"` in the cases), which code
must still enforce:

- `created` must be a date that exists
- no two artifacts may share a path
- no two artifacts may share an SBOM
- no two artifacts may share a kind, name, os and arch

No string may contain a line feed. Some regex engines let `$` match before a final
newline, so the schema states this rule separately, and every engine then agrees.

## Signing

Signing is offline, with a key you hold:

```
cosign sign-blob --key keys/release.key --signing-config config/offline-signing.json \
    --bundle manifest.sigstore.json manifest.json
```

There is no transparency log and no timestamp authority, so trust rests on the key alone.
Keep `release.key` off the build machine's disk except while signing. The hub's audit
(D2) will record every signature it accepts.

## Rules of change

v1 is frozen. A fix is allowed only where a case or the schema disagrees with this README.
Anything else, including a new field or a new artifact kind, is v2: a new directory beside
this one. Readers refuse a `schema` value they do not know.
