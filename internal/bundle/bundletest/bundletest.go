// Package bundletest makes signed bundles for tests in other packages.
package bundletest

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
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/sig"
)

const Commit = "37deca445be21ee35d0c5da665fbc39d5293dba3"

// Signer is a throwaway release key.
type Signer struct {
	k   *ecdsa.PrivateKey
	der []byte
	Pub []byte // PEM
}

func NewSigner(t testing.TB) Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return Signer{k, der, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

// PubFile writes the public key to a file and returns its path.
func (s Signer) PubFile(t testing.TB) string {
	p := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(p, s.Pub, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Sign writes manifest.sigstore.json as cosign sign-blob writes it.
func (s Signer) Sign(t testing.TB, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, bundle.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(data)
	signature, err := ecdsa.SignASN1(rand.Reader, s.k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"mediaType":            sig.BundleMediaType,
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": sig.Hint(s.der)}},
		"messageSignature": map[string]any{
			"messageDigest": map[string]string{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(d[:])},
			"signature":     base64.StdEncoding.EncodeToString(signature),
		},
	})
	if err := os.WriteFile(filepath.Join(dir, bundle.SignatureFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// BuildGo builds the Go program in srcDir for goos/goarch, without VCS
// stamping, with -ldflags passed through (e.g. "-X main.version=1").
func BuildGo(t testing.TB, srcDir, goos, goarch, ldflags string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), filepath.Base(srcDir))
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", out, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", srcDir, err, b)
	}
	return out
}

// Make builds a signed bundle of the binaries in a new directory and returns it.
func Make(t testing.TB, s Signer, name, version string, binaries ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name+"-"+version)
	_, err := bundle.Build(bundle.Options{
		Name: name, Version: version, Repo: "https://github.com/veerendra-saraswathi/S.1apo",
		Binaries: binaries, Commit: Commit, Out: dir,
		Created: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Sign(t, dir)
	return dir
}
