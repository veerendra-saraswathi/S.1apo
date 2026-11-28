# S.1apo — the delivery layer.
#
#   make test            Go tests and the manifest schema against its cases
#   make dev-keys        an UNENCRYPTED development signing key in keys/ (never for a real release)
#   make keys            the release key: cosign asks you for its password
#   make gateway-bundle  build S1.a's gateway for linux/arm64 and amd64, bundle, sign, verify
#   make verify          verify $(BUNDLE) with $(KEY).pub
#
#   D1, a registry and a node (needs Docker):
#   make up              start Zot on localhost:5050 and node-1 (status on localhost:7071)
#   make push            publish $(BUNDLE) to the registry
#   make want            tell node-1 to run mavlink-gateway $(VERSION)
#   make status          what node-1 runs
#   make d1-demo         the whole D1 story: install 0.1.0, upgrade to 0.2.0, refuse a forgery
#   make down            stop them (registry and node state are kept)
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
COMPOSE    = ZOT_IMAGE=$(ZOT_IMAGE) docker compose -f deploy/compose.yaml
REGISTRY   = localhost:5050
NODE_ARCH ?= $(shell docker version -f '{{.Server.Arch}}' 2>/dev/null || go env GOARCH)

.PHONY: help test test-go test-schema build dev-keys keys gateway-bins gateway-bundle sign verify clean \
        node-image up push want status down d1-demo

help:  ## list the targets
	@grep -hE '^[a-z][a-z-]*:.*##' $(MAKEFILE_LIST) | sed -e 's/:[^#]*## /|/' | awk -F'|' '{printf "  %-16s %s\n", $$1, $$2}'

test: test-go test-schema  ## all tests

test-go:  ## Go tests, with vet
	go vet ./...
	go test ./...

test-schema:  ## the JSON Schema gives every case in cases.json its verdict
	uv run --no-project -q --with 'jsonschema[format]==4.25.1' --with 'pytest==8.4.2' pytest -q tests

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

sign:  ## sign $(BUNDLE)/manifest.json with $(KEY).key, offline (the release key prompts for its password)
	$(if $(filter $(DEV_KEYS),$(KEY)),COSIGN_PASSWORD= )cosign sign-blob --yes --key $(KEY).key --signing-config config/offline-signing.json \
		--bundle $(BUNDLE)/manifest.sigstore.json $(BUNDLE)/manifest.json

verify: build  ## verify $(BUNDLE) with $(KEY).pub
	$(S1APO) verify -key $(KEY).pub $(BUNDLE)

node-image:  ## the node image: a linux s1apo-agent and $(KEY).pub, FROM scratch
	GOOS=linux GOARCH=$(NODE_ARCH) CGO_ENABLED=0 go build -trimpath -o deploy/node/s1apo-agent ./cmd/s1apo-agent
	cp $(KEY).pub deploy/node/release.pub
	docker build -q -t s1apo/node:dev deploy/node

up: node-image  ## start the registry and node-1
	$(COMPOSE) up -d
	@echo "registry on $(REGISTRY); node-1 status on http://localhost:7071/status"

push: build  ## publish $(BUNDLE) to the registry, verified first
	$(S1APO) push -key $(KEY).pub -registry $(REGISTRY) -plain-http $(BUNDLE)

want:  ## node-1 should run mavlink-gateway $(VERSION)
	mkdir -p deploy/nodes/node-1
	echo "registry.localhost:5000/s1apo/mavlink-gateway:$(VERSION)" > deploy/nodes/node-1/ref.tmp
	mv deploy/nodes/node-1/ref.tmp deploy/nodes/node-1/ref

status:  ## what node-1 runs
	@curl -fsS http://localhost:7071/status

down:  ## stop the registry and node-1; their volumes are kept
	$(COMPOSE) down

d1-demo:  ## install 0.1.0, upgrade to 0.2.0, refuse 0.3.0 signed by another key
	tools/d1-demo.sh

clean:  ## remove bin/ and dist/ (never keys/)
	rm -rf bin dist
