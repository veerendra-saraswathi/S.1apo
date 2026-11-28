# S.1apo — the delivery layer.
#
#   make test            Go tests and the manifest schema against its cases
#   make dev-keys        an UNENCRYPTED development signing key in keys/ (never for a real release)
#   make keys            the release key: cosign asks you for its password
#   make gateway-bundle  build S1.a's gateway for linux/arm64 and amd64, bundle, sign, verify
#   make verify          verify $(BUNDLE) with $(KEY).pub
#
#   make test-policy     the rollout policy's tests, strict check and format (needs Docker)
#
#   D2 and D3, a TLS registry, OPA, the hub and two nodes (needs Docker):
#   make up              dev PKI, node image, then registry (localhost:5050), hub (localhost:7443),
#                        node-1 and node-2 (status on localhost:7071 and :7072)
#   make push            publish $(BUNDLE) to the registry
#   make nodes           the fleet, as the hub sees it
#   make set NODE=node-1 VERSION=0.2.0   what a node should run (the hub verifies it first)
#   make audit           the hub's audit log, chain verified
#   make d2-demo         the whole D2 story
#   make d3-demo         D3: an upgrade held while a drone flies, released when it lands
#   make d4-demo         D4: bad releases roll back by themselves; releases cross an air gap
#   make down            stop everything (registry, hub and node state are kept)
#
# Variables: S1A_DIR (default ../S1.a), VERSION (0.1.0), KEY (keys/dev-cosign),
# BUILD_RECORD (an S2 build record for this exact commit; empty by default).

S1A_DIR      ?= ../S1.a
S1A_REPO     ?= https://github.com/veerendra-saraswathi/S1.a
VERSION      ?= 0.1.0
KEY          ?= keys/dev-cosign
BUILD_RECORD ?=
BUNDLE       ?= dist/mavlink-gateway-$(VERSION)
GW_BIN        = bin/s1a

S1APO = bin/s1apo
# unencrypted keys: the development key, and the demo's forger
DEV_KEYS = keys/dev-cosign bin/forger/cosign

# Zot v2.1.23 (built 2026-11-02), pinned by digest
ZOT_IMAGE ?= ghcr.io/project-zot/zot-minimal-linux-amd64:v2.1.23@sha256:63384d37f482ab49e112e006dba47855edcac567db247d2be9b0fe6a05da7b33
# OPA 1.20.2, the version S2 runs, pinned by digest
OPA_IMAGE ?= openpolicyagent/opa:1.20.2@sha256:7b15f9d96345dfa639322ad97f65a0b38260f95efcdd7f5c24e284228708f06c
export ZOT_IMAGE OPA_IMAGE
COMPOSE    = docker compose -f deploy/compose.yaml
REGISTRY   = localhost:5050
NODE_ARCH ?= $(shell docker version -f '{{.Server.Arch}}' 2>/dev/null || go env GOARCH)

.PHONY: help test test-go test-schema build dev-keys keys gateway-bins gateway-bundle sign verify clean \
        dev-pki node-image up push nodes set audit down d2-demo d3-demo d4-demo test-policy bad-bundle

help:  ## list the targets
	@grep -hE '^[a-z][a-z0-9-]*:.*##' $(MAKEFILE_LIST) | sed -e 's/:[^#]*## /|/' | awk -F'|' '{printf "  %-16s %s\n", $$1, $$2}'

test: test-go test-schema  ## all tests

test-go:  ## Go tests, with vet
	go vet ./...
	go test ./...

test-schema:  ## the JSON Schema gives every case in cases.json its verdict
	uv run --no-project -q --with 'jsonschema[format]==4.25.1' --with 'pytest==8.4.2' pytest -q tests

# OPA in a throwaway container (docker's --rm removes the container, nothing else)
OPA = docker run --rm -v $(CURDIR)/policies:/policies:ro $(OPA_IMAGE)

test-policy:  ## the rollout policy: opa test, check --strict, fmt
	$(OPA) test /policies
	$(OPA) check --strict /policies
	@test -z "$$($(OPA) fmt --list /policies)" || { echo "run: opa fmt -w policies"; exit 1; }

build:  ## bin/s1apo
	go build -trimpath -o $(S1APO) ./cmd/s1apo

dev-keys:  ## an unencrypted development key, keys/dev-cosign.{key,pub}
	@test ! -e keys/dev-cosign.key || { echo "keys/dev-cosign.key exists"; exit 1; }
	mkdir -p keys
	COSIGN_PASSWORD= cosign generate-key-pair --output-key-prefix keys/dev-cosign

keys:  ## the release key, keys/release.{key,pub}; cosign prompts for its password
	@test ! -e keys/release.key || { echo "keys/release.key exists"; exit 1; }
	mkdir -p keys
	cosign generate-key-pair --output-key-prefix keys/release

gateway-bins:  ## S1.a's gateway for linux/arm64 and linux/amd64, with its commit stamped in
	@test -d $(S1A_DIR)/gateways || { echo "no S1.a checkout at $(S1A_DIR); set S1A_DIR"; exit 1; }
	mkdir -p $(GW_BIN)
	for arch in arm64 amd64; do \
		(cd $(S1A_DIR)/gateways && GOOS=linux GOARCH=$$arch CGO_ENABLED=0 \
			go build -trimpath -o $(CURDIR)/$(GW_BIN)/mavlink-gateway-linux-$$arch ./mavlink-gateway/cmd/mavlink-gateway) || exit 1; \
	done

gateway-bundle: build gateway-bins  ## bundle the gateway, sign it with $(KEY), verify it
	@test ! -e $(BUNDLE) || { echo "$(BUNDLE) exists; a bundle is written once (rm -r it, or set VERSION)"; exit 1; }
	$(S1APO) bundle -name mavlink-gateway -version $(VERSION) -repo $(S1A_REPO) \
		-contract telemetry/v1 $(if $(BUILD_RECORD),-build-record $(BUILD_RECORD)) \
		-binary $(GW_BIN)/mavlink-gateway-linux-arm64 -binary $(GW_BIN)/mavlink-gateway-linux-amd64 \
		-out $(BUNDLE)
	$(MAKE) --no-print-directory sign verify

bad-bundle: build  ## a deliberately bad mavlink-gateway VERSION, MODE=crash or deaf, for the rollback demo
	@test -n "$(MODE)" || { echo "set MODE=crash or MODE=deaf"; exit 1; }
	@test ! -e $(BUNDLE) || { echo "$(BUNDLE) exists"; exit 1; }
	mkdir -p bin/bad
	for arch in arm64 amd64; do \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags "-X main.mode=$(MODE)" \
			-o bin/bad/mavlink-gateway-linux-$$arch ./tools/badgw/mavlink-gateway || exit 1; \
	done
	$(S1APO) bundle -name mavlink-gateway -version $(VERSION) -repo https://github.com/veerendra-saraswathi/S.1apo \
		-contract telemetry/v1 -allow-dirty \
		-binary bin/bad/mavlink-gateway-linux-arm64 -binary bin/bad/mavlink-gateway-linux-amd64 -out $(BUNDLE)
	$(MAKE) --no-print-directory sign verify

sign:  ## sign $(BUNDLE)/manifest.json with $(KEY).key, offline (the release key prompts for its password)
	$(if $(filter $(DEV_KEYS),$(KEY)),COSIGN_PASSWORD= )cosign sign-blob --yes --key $(KEY).key --signing-config config/offline-signing.json \
		--bundle $(BUNDLE)/manifest.sigstore.json $(BUNDLE)/manifest.json

verify: build  ## verify $(BUNDLE) with $(KEY).pub
	$(S1APO) verify -key $(KEY).pub $(BUNDLE)

dev-pki:  ## a development CA and certificates in pki/: registry, hub, node-1, node-2, operator
	@test -f pki/ca.pem || { \
		$(S1APO) pki init -dir pki && \
		$(S1APO) pki issue -dir pki -kind server -name registry -dns registry && \
		$(S1APO) pki issue -dir pki -kind server -name hub -dns hub && \
		$(S1APO) pki issue -dir pki -kind node -name node-1 && \
		$(S1APO) pki issue -dir pki -kind node -name node-2 && \
		$(S1APO) pki issue -dir pki -kind operator -name operator; }
	@chmod 644 pki/*.key  # read by the containers' users through the bind mounts; development only

node-image:  ## one image for the hub and the nodes: linux s1apo-agent, s1apo-hub and $(KEY).pub, FROM scratch
	GOOS=linux GOARCH=$(NODE_ARCH) CGO_ENABLED=0 go build -trimpath -o deploy/node/ ./cmd/s1apo-agent ./cmd/s1apo-hub
	cp $(KEY).pub deploy/node/release.pub
	docker build -q -t s1apo/node:dev deploy/node

up: build dev-pki node-image  ## start the registry, the hub and two nodes
	$(COMPOSE) up -d
	@echo "registry localhost:5050, hub https://localhost:7443, node-1 :7071, node-2 :7072"

push: build  ## publish $(BUNDLE) to the registry, verified first
	$(S1APO) push -key $(KEY).pub -registry $(REGISTRY) -ca pki/ca.pem $(BUNDLE)

nodes: build  ## the fleet, as the hub sees it
	@$(S1APO) hub nodes

set: build  ## NODE should run mavlink-gateway VERSION
	@test -n "$(NODE)" || { echo "set NODE=node-1"; exit 1; }
	$(S1APO) hub set $(NODE) mavlink-gateway $(VERSION)

audit: build  ## the hub's audit log
	@$(S1APO) hub audit

down:  ## stop everything; volumes are kept
	$(COMPOSE) down

d2-demo:  ## two nodes, one upgrade, two refusals, the hub down, the audit trail
	tools/d2-demo.sh

d3-demo:  ## an upgrade held while drones fly and released when they land; overrides; policy down
	tools/d3-demo.sh

d4-demo:  ## bad releases roll back by themselves; releases cross an air gap to site B
	tools/d4-demo.sh

clean:  ## remove bin/ and dist/ (never keys/)
	rm -rf bin dist
