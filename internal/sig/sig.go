// Package sig checks the signature on a release manifest without cosign and
// without a network: a node needs only the release public key.
//
// The signature is a Sigstore bundle (v0.3) as written by
//
//	cosign sign-blob --key cosign.key --signing-config config/offline-signing.json \
//	    --bundle manifest.sigstore.json manifest.json
//
// The offline signing config has no transparency log and no timestamp
// authority, so the bundle holds a message signature and a key hint only.
// Trust rests on the key: whoever holds cosign.key can release.
package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// BundleMediaType is the Sigstore bundle version this package reads.
const BundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// Bundle is the part of a Sigstore bundle that a key-signed blob uses.
type Bundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		PublicKey *struct {
			Hint string `json:"hint"`
		} `json:"publicKey"`
	} `json:"verificationMaterial"`
	MessageSignature *struct {
		MessageDigest struct {
			Algorithm string `json:"algorithm"`
			Digest    string `json:"digest"`
		} `json:"messageDigest"`
		Signature string `json:"signature"`
	} `json:"messageSignature"`
}

// PublicKey reads a PEM "PUBLIC KEY" holding an ECDSA P-256 key, as
// cosign generate-key-pair writes it.
func PublicKey(pemBytes []byte) (*ecdsa.PublicKey, []byte, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, nil, errors.New("sig: no PEM PUBLIC KEY block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("sig: more than one PEM block in the key file")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("sig: %w", err)
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, errors.New("sig: the key is not ECDSA P-256")
	}
	return pub, block.Bytes, nil
}

// Hint is what cosign writes as the key hint: the base64 SHA-256 of the
// key's DER encoding.
func Hint(der []byte) string {
	h := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(h[:])
}

// Verify checks that bundleJSON is a valid signature over blob by the key in
// pemKey. It fails closed: an unknown bundle version, another digest
// algorithm, a hint for another key or a digest of other bytes is refused.
func Verify(blob, bundleJSON, pemKey []byte) error {
	pub, der, err := PublicKey(pemKey)
	if err != nil {
		return err
	}
	var b Bundle
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		return fmt.Errorf("sig: bundle: %w", err)
	}
	if b.MediaType != BundleMediaType {
		return fmt.Errorf("sig: bundle media type %q, want %q", b.MediaType, BundleMediaType)
	}
	ms := b.MessageSignature
	if ms == nil {
		return errors.New("sig: bundle has no message signature")
	}
	if ms.MessageDigest.Algorithm != "SHA2_256" {
		return fmt.Errorf("sig: digest algorithm %q, want SHA2_256", ms.MessageDigest.Algorithm)
	}
	if pk := b.VerificationMaterial.PublicKey; pk != nil && pk.Hint != "" && pk.Hint != Hint(der) {
		return errors.New("sig: the bundle was signed by another key")
	}
	digest := sha256.Sum256(blob)
	claimed, err := base64.StdEncoding.DecodeString(ms.MessageDigest.Digest)
	if err != nil || !bytes.Equal(claimed, digest[:]) {
		return errors.New("sig: the bundle signs other bytes than manifest.json")
	}
	signature, err := base64.StdEncoding.DecodeString(ms.Signature)
	if err != nil {
		return fmt.Errorf("sig: signature: %w", err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], signature) {
		return errors.New("sig: invalid signature")
	}
	return nil
}
