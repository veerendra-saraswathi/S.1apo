package transfer

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/bundle/bundletest"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci/ocitest"
)

var ctx = context.Background()

type sites struct {
	a, b *ocitest.Registry
	c    *oci.Client
	key  bundletest.Signer
}

func newSites(t *testing.T) *sites {
	s := &sites{a: ocitest.New(), b: ocitest.New(), c: &oci.Client{PlainHTTP: true}, key: bundletest.NewSigner(t)}
	t.Cleanup(s.a.Close)
	t.Cleanup(s.b.Close)
	return s
}

func (s *sites) publish(t *testing.T, version string, signer bundletest.Signer) string {
	bin := bundletest.BuildGo(t, filepath.Join("..", "bundle", "testdata", "hello"), runtime.GOOS, runtime.GOARCH, "")
	dir := bundletest.Make(t, signer, "hello", version, bin)
	m, err := bundle.Verify(dir, signer.Pub)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.c.Push(ctx, oci.Ref{Host: s.a.Host(), Repo: "s1apo/hello", Tag: version}, dir, m)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (s *sites) export(t *testing.T, names ...string) []byte {
	var buf bytes.Buffer
	if _, err := Export(ctx, s.c, s.a.Host(), names, s.key.Pub, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAcrossTheGap(t *testing.T) {
	s := newSites(t)
	d1 := s.publish(t, "1.0.0", s.key)
	d2 := s.publish(t, "1.1.0", s.key)
	tarball := s.export(t, "hello@1.0.0", "hello@1.1.0")

	idx, err := Import(ctx, s.c, s.b.Host(), bytes.NewReader(tarball), s.key.Pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Releases) != 2 {
		t.Fatalf("index: %+v", idx)
	}
	for v, want := range map[string]string{"1.0.0": d1, "1.1.0": d2} {
		got, err := s.c.Resolve(ctx, oci.Ref{Host: s.b.Host(), Repo: "s1apo/hello", Tag: v})
		if err != nil || got != want {
			t.Fatalf("site B %s: %s %v, want %s", v, got, err, want)
		}
	}
	// Importing the same transfer again changes nothing.
	if _, err := Import(ctx, s.c, s.b.Host(), bytes.NewReader(tarball), s.key.Pub); err != nil {
		t.Fatalf("second import: %v", err)
	}
}

func TestExportRefusesWhatDoesNotVerify(t *testing.T) {
	s := newSites(t)
	s.publish(t, "1.0.0", bundletest.NewSigner(t))
	var buf bytes.Buffer
	if _, err := Export(ctx, s.c, s.a.Host(), []string{"hello@1.0.0"}, s.key.Pub, &buf); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("exported a forgery: %v", err)
	}
}

// entries reads a tar into (name, data) pairs, to rebuild it changed.
type entry struct {
	h    tar.Header
	data []byte
}

func read(t *testing.T, b []byte) []entry {
	var out []entry
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		out = append(out, entry{*h, data})
	}
}

func write(es []entry) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		e.h.Size = int64(len(e.data))
		tw.WriteHeader(&e.h)
		tw.Write(e.data)
	}
	tw.Close()
	return buf.Bytes()
}

func TestHostileTransfersRefused(t *testing.T) {
	s := newSites(t)
	s.publish(t, "1.0.0", s.key)
	good := read(t, s.export(t, "hello@1.0.0"))
	binary := -1
	for i, e := range good {
		if strings.Contains(e.h.Name, "/files/") {
			binary = i
		}
	}

	cases := map[string]struct {
		change func([]entry) []entry
		want   string
	}{
		"a path that climbs out": {func(es []entry) []entry {
			return append(es, entry{tar.Header{Name: "releases/hello-1.0.0/../../../etc/x", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("x")})
		}, "not a file of a listed release"},
		"an absolute path": {func(es []entry) []entry {
			return append(es, entry{tar.Header{Name: "/etc/cron.d/x", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("x")})
		}, "not a file of a listed release"},
		"a symlink": {func(es []entry) []entry {
			return append(es, entry{tar.Header{Name: "releases/hello-1.0.0/files/link", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"}, nil})
		}, "not a regular file"},
		"a file of an unlisted release": {func(es []entry) []entry {
			return append(es, entry{tar.Header{Name: "releases/evil-1.0.0/manifest.json", Typeflag: tar.TypeReg, Mode: 0o644}, []byte("{}")})
		}, "not a file of a listed release"},
		"the index not first": {func(es []entry) []entry {
			es[0], es[1] = es[1], es[0]
			return es
		}, "must come first"},
		"a changed binary": {func(es []entry) []entry {
			es[binary].data = append([]byte{}, es[binary].data...)
			es[binary].data[100] ^= 1
			return es
		}, "does not verify"},
		"a listed release left out": {func(es []entry) []entry {
			var out []entry
			for _, e := range es {
				if !strings.HasPrefix(e.h.Name, "releases/") {
					out = append(out, e)
				}
			}
			return out
		}, "listed but not included"},
		"an index digest that lies": {func(es []entry) []entry {
			var idx Index
			json.Unmarshal(es[0].data, &idx)
			idx.Releases[0].Digest = "sha256:" + strings.Repeat("0", 64)
			es[0].data, _ = json.Marshal(idx)
			return es
		}, "but was sha256:0000"},
	}
	for name, c := range cases {
		es := make([]entry, len(good))
		copy(es, good)
		_, err := Import(ctx, s.c, s.b.Host(), bytes.NewReader(write(c.change(es))), s.key.Pub)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}
