package bundle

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
	"strings"
	"testing"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/sig"
)

const commit = "37deca445be21ee35d0c5da665fbc39d5293dba3"

// hello builds testdata/hello for linux/arm64 without VCS stamping, the way
// a binary arrives from a build that did not record its commit.
func hello(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "hello")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, ".")
	cmd.Dir = filepath.Join("testdata", "hello")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return out
}

type signer struct {
	k   *ecdsa.PrivateKey
	pub []byte
	der []byte
}

func newSigner(t *testing.T) signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return signer{k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), der}
}

// sign writes manifest.sigstore.json in the form cosign sign-blob writes it.
func (s signer) sign(t *testing.T, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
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
	if err := os.WriteFile(filepath.Join(dir, SignatureFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func options(t *testing.T, out string, bin string) Options {
	cfg := filepath.Join(t.TempDir(), "gateway.env")
	if err := os.WriteFile(cfg, []byte("RATE_HZ=10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return Options{
		Name: "hello", Version: "0.1.0", Repo: "https://github.com/veerendra-saraswathi/S.1apo",
		Contracts: []string{"telemetry/v1"}, Binaries: []string{bin}, Configs: []string{cfg},
		Commit: commit, Created: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), Out: out,
	}
}

func TestBuildSignVerify(t *testing.T) {
	bin := hello(t)
	s := newSigner(t)
	dir := filepath.Join(t.TempDir(), "b")
	m, err := Build(options(t, dir, bin))
	if err != nil {
		t.Fatal(err)
	}
	a := m.Artifacts[0]
	if a.OS != "linux" || a.Arch != "arm64" || a.Path != "files/hello-linux-arm64" || a.Name != "hello" {
		t.Fatalf("os/arch/path/name not read from the binary: %+v", a)
	}
	if m.Source.Commit != commit || *m.Source.Dirty {
		t.Fatalf("source %+v", m.Source)
	}
	if _, err := Verify(dir, s.pub); err == nil || !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("unsigned bundle: %v", err)
	}
	s.sign(t, dir)
	if _, err := Verify(dir, s.pub); err != nil {
		t.Fatalf("good bundle refused: %v", err)
	}
	if _, err := Verify(dir, newSigner(t).pub); err == nil {
		t.Fatal("accepted a bundle signed by another key")
	}
	var sbom map[string]any
	raw, _ := os.ReadFile(filepath.Join(dir, "sbom", "hello-linux-arm64.spdx.json"))
	if err := json.Unmarshal(raw, &sbom); err != nil || sbom["spdxVersion"] != "SPDX-2.3" {
		t.Fatalf("SBOM: %v %v", err, sbom["spdxVersion"])
	}
}

// Every change to a signed bundle after signing is refused.
func TestTamperingRefused(t *testing.T) {
	bin := hello(t)
	s := newSigner(t)
	golden := filepath.Join(t.TempDir(), "golden")
	if _, err := Build(options(t, golden, bin)); err != nil {
		t.Fatal(err)
	}
	s.sign(t, golden)

	cases := map[string]struct {
		change func(dir string) error
		want   string
	}{
		"a byte of the binary": {func(d string) error {
			return flip(filepath.Join(d, "files", "hello-linux-arm64"))
		}, "sha256"},
		"a byte of the SBOM": {func(d string) error {
			return flip(filepath.Join(d, "sbom", "hello-linux-arm64.spdx.json"))
		}, "sha256"},
		"the binary truncated": {func(d string) error {
			return os.Truncate(filepath.Join(d, "files", "hello-linux-arm64"), 10)
		}, "bytes"},
		"a byte of the manifest": {func(d string) error {
			return flip(filepath.Join(d, ManifestFile))
		}, "other bytes"},
		"an extra file": {func(d string) error {
			return os.WriteFile(filepath.Join(d, "files", "backdoor"), []byte("x"), 0o755)
		}, "unlisted file files/backdoor"},
		"an extra directory": {func(d string) error {
			return os.Mkdir(filepath.Join(d, "hooks"), 0o755)
		}, "unlisted directory"},
		"a listed file removed": {func(d string) error {
			return os.Remove(filepath.Join(d, "files", "gateway.env"))
		}, "listed but missing"},
		"the binary swapped for a symlink": {func(d string) error {
			p := filepath.Join(d, "files", "hello-linux-arm64")
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Symlink("/bin/sh", p)
		}, "not a regular file"},
		"the signature removed": {func(d string) error {
			return os.Remove(filepath.Join(d, SignatureFile))
		}, "unsigned"},
	}
	for name, c := range cases {
		dir := filepath.Join(t.TempDir(), "b")
		if err := os.CopyFS(dir, os.DirFS(golden)); err != nil {
			t.Fatal(err)
		}
		if err := c.change(dir); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err := Verify(dir, s.pub)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}

func TestBuildRefusals(t *testing.T) {
	bin := hello(t)
	cases := map[string]struct {
		change func(*Options)
		want   string
	}{
		"no commit known":        {func(o *Options) { o.Commit = "" }, "no binary records its commit"},
		"dirty without allowing": {func(o *Options) { o.Dirty = true }, "uncommitted changes"},
		"a bad version":          {func(o *Options) { o.Version = "v1" }, "version"},
		"a plain-http repo":      {func(o *Options) { o.Repo = "http://example.com/x" }, "source.repo"},
		"not a Go binary":        {func(o *Options) { o.Binaries = []string{o.Configs[0]} }, "not a Go binary"},
		"nothing at all":         {func(o *Options) { o.Binaries, o.Configs = nil, nil }, "nothing to bundle"},
	}
	for name, c := range cases {
		o := options(t, filepath.Join(t.TempDir(), "b"), bin)
		c.change(&o)
		_, err := Build(o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}

	o := options(t, filepath.Join(t.TempDir(), "b"), bin)
	o.Dirty, o.AllowDirty = true, true
	m, err := Build(o)
	if err != nil || !*m.Source.Dirty {
		t.Fatalf("an allowed dirty bundle must say dirty: %v", err)
	}
	if _, err := Build(o); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrote a bundle: %v", err)
	}
}

func TestSameInputsSameManifest(t *testing.T) {
	bin := hello(t)
	read := func() string {
		dir := filepath.Join(t.TempDir(), "b")
		o := options(t, dir, bin)
		if _, err := Build(o); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
		return string(b)
	}
	if a, b := read(), read(); a != b {
		t.Fatalf("two builds of the same inputs differ:\n%s\n%s", a, b)
	}
}

func flip(p string) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	b[len(b)/2] ^= 0x20
	return os.WriteFile(p, b, 0o644)
}
