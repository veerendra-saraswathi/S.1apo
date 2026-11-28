# S.1apo — the delivery layer.
#
#   make test            Go tests and the manifest schema against its cases
#   make dev-keys        an UNENCRYPTED development signing key in keys/ (never for a real release)
#   make keys            the release key: cosign asks you for its password
#   make gateway-bundle  build S1.a's gateway for linux/arm64 and amd64, bundle, sign, verify
#   make verify          verify $(BUNDLE) with $(KEY).pub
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

.PHONY: help test test-go test-schema build dev-keys keys gateway-bins gateway-bundle sign verify clean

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
	$(if $(filter keys/dev-cosign,$(KEY)),COSIGN_PASSWORD= )cosign sign-blob --yes --key $(KEY).key --signing-config config/offline-signing.json \
		--bundle $(BUNDLE)/manifest.sigstore.json $(BUNDLE)/manifest.json

verify: build  ## verify $(BUNDLE) with $(KEY).pub
	$(S1APO) verify -key $(KEY).pub $(BUNDLE)

clean:  ## remove bin/ and dist/ (never keys/)
	rm -rf bin dist
