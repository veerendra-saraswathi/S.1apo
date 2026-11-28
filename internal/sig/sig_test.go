package sig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A bundle cosign 3.1.4 wrote over testdata/blob.json with testdata/cosign.pub
// (key generated for this test only; its private half was discarded).
func TestVerifiesCosignBundle(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	blob, bundle, key := read("blob.json"), read("blob.sigstore.json"), read("cosign.pub")
	if err := Verify(blob, bundle, key); err != nil {
		t.Fatalf("cosign's own bundle refused: %v", err)
	}
	tampered := append([]byte{}, blob...)
	tampered[len(tampered)-2] ^= 1
	if err := Verify(tampered, bundle, key); err == nil {
		t.Fatal("accepted a changed blob")
	}
}

func sign(t *testing.T, k *ecdsa.PrivateKey, blob []byte, hint string) []byte {
	t.Helper()
	d := sha256.Sum256(blob)
	s, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"mediaType":            BundleMediaType,
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": hint}},
		"messageSignature": map[string]any{
			"messageDigest": map[string]string{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(d[:])},
			"signature":     base64.StdEncoding.EncodeToString(s),
		},
	})
	return b
}

func key(t *testing.T) (*ecdsa.PrivateKey, []byte, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), Hint(der)
}

func TestRefusals(t *testing.T) {
	blob := []byte(`{"schema":"s1apo.release/v1"}` + "\n")
	k, pub, hint := key(t)
	_, otherPub, otherHint := key(t)
	good := sign(t, k, blob, hint)
	if err := Verify(blob, good, pub); err != nil {
		t.Fatalf("good bundle refused: %v", err)
	}
	cases := map[string]struct {
		bundle []byte
		key    []byte
		want   string
	}{
		"another key":           {good, otherPub, "another key"},
		"another key, no hint":  {sign(t, k, blob, ""), otherPub, "invalid signature"},
		"hint for another key":  {sign(t, k, blob, otherHint), pub, "another key"},
		"older bundle version":  {[]byte(strings.Replace(string(good), "v0.3", "v0.2", 1)), pub, "media type"},
		"not a bundle":          {[]byte(`[]`), pub, "bundle"},
		"no message signature":  {[]byte(`{"mediaType":"` + BundleMediaType + `"}`), pub, "no message signature"},
		"digest of other bytes": {sign(t, k, []byte("other"), hint), pub, "other bytes"},
		"key file is not a key": {good, []byte("hello"), "PEM"},
	}
	for name, c := range cases {
		err := Verify(blob, c.bundle, c.key)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}
