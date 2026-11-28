package oci

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/bundle/bundletest"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci/ocitest"
)

var ctx = context.Background()

func setup(t *testing.T) (*ocitest.Registry, *Client, bundletest.Signer, string, Ref) {
	reg := ocitest.New()
	t.Cleanup(reg.Close)
	s := bundletest.NewSigner(t)
	bin := bundletest.BuildGo(t, filepath.Join("..", "bundle", "testdata", "hello"), runtime.GOOS, runtime.GOARCH, "")
	dir := bundletest.Make(t, s, "hello", "0.1.0", bin)
	return reg, &Client{PlainHTTP: true}, s, dir, Ref{Host: reg.Host(), Repo: "s1apo/hello", Tag: "0.1.0"}
}

func push(t *testing.T, c *Client, r Ref, dir string, key []byte) string {
	t.Helper()
	m, err := bundle.Verify(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.Push(ctx, r, dir, m)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPushPullVerify(t *testing.T) {
	_, c, s, dir, r := setup(t)
	d := push(t, c, r, dir, s.Pub)
	if got, err := c.Resolve(ctx, r); err != nil || got != d {
		t.Fatalf("resolve: %q %v, want %q", got, err, d)
	}
	if again := push(t, c, r, dir, s.Pub); again != d {
		t.Fatalf("pushing the same bundle again changed the digest: %s", again)
	}
	out := filepath.Join(t.TempDir(), "pulled")
	got, err := c.Pull(ctx, r, out)
	if err != nil || got != d {
		t.Fatalf("pull: %q %v", got, err)
	}
	if _, err := bundle.Verify(out, s.Pub); err != nil {
		t.Fatalf("pulled bundle does not verify: %v", err)
	}
	missing := r
	missing.Tag = "9.9.9"
	if d, err := c.Resolve(ctx, missing); err != nil || d != "" {
		t.Fatalf("missing tag: %q %v", d, err)
	}
}

func TestVersionIsReleasedOnce(t *testing.T) {
	_, c, s, first, r := setup(t)
	push(t, c, r, first, s.Pub)
	bin := bundletest.BuildGo(t, filepath.Join("..", "bundle", "testdata", "hello"), "linux", "arm64", "")
	other := bundletest.Make(t, s, "hello", "0.1.0", bin)
	m, _ := bundle.Verify(other, s.Pub)
	if _, err := c.Push(ctx, r, other, m); err == nil || !strings.Contains(err.Error(), "released once") {
		t.Fatalf("overwrote a version: %v", err)
	}
}

func TestPullRefusals(t *testing.T) {
	reg, c, s, dir, r := setup(t)
	push(t, c, r, dir, s.Pub)
	mm, _, err := c.fetchManifest(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	m := *mm

	// A blob served with other bytes.
	reg.Corrupt[m.Layers[0].Digest] = []byte(strings.Repeat("x", int(m.Layers[0].Size)))
	if _, err := c.Pull(ctx, r, filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("corrupt blob: %v", err)
	}
	delete(reg.Corrupt, m.Layers[0].Digest)

	hostile := func(change func(*Manifest)) error {
		h := m
		h.Layers = append([]Descriptor{}, m.Layers...)
		change(&h)
		b, _ := json.Marshal(h)
		reg.SetManifest(r.Repo, "evil", b)
		e := r
		e.Tag = "evil"
		_, err := c.Pull(ctx, e, filepath.Join(t.TempDir(), "p"))
		return err
	}
	cases := map[string]struct {
		change func(*Manifest)
		want   string
	}{
		"a path that climbs out": {func(h *Manifest) {
			h.Layers[0] = Descriptor{MediaType: "x", Digest: h.Layers[0].Digest, Size: h.Layers[0].Size,
				Annotations: map[string]string{titleAnnotation: "../../etc/cron.d/x"}}
		}, "not a bundle path"},
		"an absolute path": {func(h *Manifest) {
			h.Layers[0].Annotations = map[string]string{titleAnnotation: "/etc/passwd"}
		}, "not a bundle path"},
		"one path twice": {func(h *Manifest) { h.Layers = append(h.Layers, h.Layers[0]) }, "twice"},
		"a size that lies": {func(h *Manifest) {
			l := h.Layers[0]
			l.Size--
			h.Layers[0] = l
		}, "bytes"},
		"another artifact type": {func(h *Manifest) { h.ArtifactType = "application/vnd.oci.image.config.v1+json" }, "not an S.1apo release"},
	}
	for name, tc := range cases {
		if err := hostile(tc.change); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestPlainHTTPOnlyToLocalhost(t *testing.T) {
	c := &Client{PlainHTTP: true}
	_, err := c.Resolve(ctx, Ref{Host: "registry.example.com:5000", Repo: "s1apo/x", Tag: "1.0.0"})
	if err == nil || !strings.Contains(err.Error(), "only a registry on localhost") {
		t.Fatalf("plain http to a remote host: %v", err)
	}
}

func TestParseRef(t *testing.T) {
	r, err := ParseRef("localhost:5000/s1apo/mavlink-gateway:0.1.0")
	if err != nil || r.Host != "localhost:5000" || r.Repo != "s1apo/mavlink-gateway" || r.Tag != "0.1.0" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, bad := range []string{"mavlink-gateway:0.1.0", "localhost:5000/S1apo/x:1", "localhost:5000/s1apo/x", "localhost:5000/s1apo/x:"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
