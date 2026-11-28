// Package transfer moves releases across an air gap as one tar file.
//
//	transfer.json                 {"format": "s1apo.transfer/v1", "created", "releases": [{name, version, digest}]}
//	releases/<name>-<version>/    each release's bundle, exactly as the registry held it
//
// Export pulls each release, verifies it, and records the OCI manifest digest
// the source registry gave it. Import unpacks into a fresh directory, taking
// only regular files at bundle paths, verifies every bundle's signature
// again, pushes it, and checks that the destination registry ends up with
// the same digest: a release pinned by digest at one site means the same
// bytes at the other.
//
// The tar itself is not signed. It does not need to be: every bundle in it
// is, and anything that does not verify is refused, as is anything in the
// tar that is not a listed bundle file.
package transfer

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
)

const (
	Format    = "s1apo.transfer/v1"
	IndexFile = "transfer.json"
	// Limits a hostile tar cannot get past.
	MaxFileBytes  = 2 << 30
	MaxTotalBytes = 16 << 30
	MaxEntries    = 10000
)

// Index is transfer.json.
type Index struct {
	Format   string    `json:"format"`
	Created  string    `json:"created"`
	Releases []Release `json:"releases"`
}

type Release struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"` // OCI manifest digest at the source registry
}

func (r Release) dir() string { return r.Name + "-" + r.Version }

var (
	reDir        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}-[0-9A-Za-z.-]{1,128}$`)
	reBundlePath = regexp.MustCompile(`^(manifest\.json|manifest\.sigstore\.json|files/[A-Za-z0-9][A-Za-z0-9._-]{0,254}|sbom/[A-Za-z0-9][A-Za-z0-9._-]{0,254}\.spdx\.json)$`)
)

// Export writes refs (repo:tag on registry) to w as a transfer, verifying
// each with key first.
func Export(ctx context.Context, c *oci.Client, registry string, names []string, key []byte, w io.Writer) (*Index, error) {
	work, err := os.MkdirTemp("", "s1apo-export-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	idx := &Index{Format: Format, Created: time.Now().UTC().Format(time.RFC3339)}
	for _, nv := range names {
		name, version, ok := strings.Cut(nv, "@")
		if !ok {
			return nil, fmt.Errorf("transfer: %q: want name@version", nv)
		}
		ref := oci.Ref{Host: registry, Repo: "s1apo/" + name, Tag: version}
		r := Release{Name: name, Version: version}
		dir := filepath.Join(work, r.dir())
		if r.Digest, err = c.Pull(ctx, ref, dir); err != nil {
			return nil, err
		}
		m, err := bundle.Verify(dir, key)
		if err != nil {
			return nil, fmt.Errorf("transfer: %s does not verify: %w", ref, err)
		}
		if m.Name != name || m.Version != version {
			return nil, fmt.Errorf("transfer: %s holds %s %s", ref, m.Name, m.Version)
		}
		idx.Releases = append(idx.Releases, r)
	}
	tw := tar.NewWriter(w)
	b, _ := json.MarshalIndent(idx, "", "  ")
	if err := writeEntry(tw, IndexFile, append(b, '\n')); err != nil {
		return nil, err
	}
	for _, r := range idx.Releases {
		root := filepath.Join(work, r.dir())
		var files []string
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(root, p)
				files = append(files, filepath.ToSlash(rel))
			}
			return err
		})
		sort.Strings(files)
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
			if err != nil {
				return nil, err
			}
			if err := writeEntry(tw, "releases/"+r.dir()+"/"+f, data); err != nil {
				return nil, err
			}
		}
	}
	return idx, tw.Close()
}

func writeEntry(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)),
		ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// Import reads a transfer from r, verifies every bundle with key, pushes each
// to registry, and checks it lands with the digest it had at the source.
func Import(ctx context.Context, c *oci.Client, registry string, r io.Reader, key []byte) (*Index, error) {
	work, err := os.MkdirTemp("", "s1apo-import-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	idx, err := unpack(r, work)
	if err != nil {
		return nil, err
	}
	for _, rel := range idx.Releases {
		dir := filepath.Join(work, rel.dir())
		m, err := bundle.Verify(dir, key)
		if err != nil {
			return nil, fmt.Errorf("transfer: %s %s does not verify: %w", rel.Name, rel.Version, err)
		}
		if m.Name != rel.Name || m.Version != rel.Version {
			return nil, fmt.Errorf("transfer: %s holds %s %s", rel.dir(), m.Name, m.Version)
		}
		ref := oci.Ref{Host: registry, Repo: "s1apo/" + rel.Name, Tag: rel.Version}
		got, err := c.Push(ctx, ref, dir, m)
		if err != nil {
			return nil, err
		}
		if got != rel.Digest {
			return nil, fmt.Errorf("transfer: %s landed as %s, but was %s at the source", ref, got, rel.Digest)
		}
	}
	return idx, nil
}

// unpack extracts a transfer into dir, refusing anything but regular files at
// listed bundle paths, and returns its index.
func unpack(r io.Reader, dir string) (*Index, error) {
	tr := tar.NewReader(r)
	var idx *Index
	var total int64
	seen := map[string]bool{}
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("transfer: %w", err)
		}
		if n >= MaxEntries {
			return nil, errors.New("transfer: too many entries")
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("transfer: %q is not a regular file", h.Name)
		}
		if h.Size < 0 || h.Size > MaxFileBytes {
			return nil, fmt.Errorf("transfer: %q is too large", h.Name)
		}
		if total += h.Size; total > MaxTotalBytes {
			return nil, errors.New("transfer: larger than 16 GiB")
		}
		if seen[h.Name] {
			return nil, fmt.Errorf("transfer: %q twice", h.Name)
		}
		seen[h.Name] = true
		if h.Name == IndexFile {
			if n != 0 {
				return nil, errors.New("transfer: transfer.json must come first")
			}
			idx = &Index{}
			dec := json.NewDecoder(io.LimitReader(tr, 1<<20))
			dec.DisallowUnknownFields()
			if err := dec.Decode(idx); err != nil {
				return nil, fmt.Errorf("transfer: index: %w", err)
			}
			if idx.Format != Format {
				return nil, fmt.Errorf("transfer: format %q, want %q", idx.Format, Format)
			}
			for _, rel := range idx.Releases {
				if !reDir.MatchString(rel.dir()) || !strings.HasPrefix(rel.Digest, "sha256:") {
					return nil, fmt.Errorf("transfer: index lists %+v", rel)
				}
			}
			continue
		}
		if idx == nil {
			return nil, errors.New("transfer: transfer.json must come first")
		}
		rest, ok := strings.CutPrefix(h.Name, "releases/")
		d, file, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 || !listed(idx, d) || !reBundlePath.MatchString(file) || path.Clean(h.Name) != h.Name {
			return nil, fmt.Errorf("transfer: %q is not a file of a listed release", h.Name)
		}
		dst := filepath.Join(dir, d, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(f, io.LimitReader(tr, h.Size))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
	}
	if idx == nil {
		return nil, errors.New("transfer: no transfer.json")
	}
	for _, rel := range idx.Releases {
		if _, err := os.Stat(filepath.Join(dir, rel.dir(), bundle.ManifestFile)); err != nil {
			return nil, fmt.Errorf("transfer: %s is listed but not included", rel.dir())
		}
	}
	return idx, nil
}

func listed(idx *Index, d string) bool {
	for _, r := range idx.Releases {
		if r.dir() == d {
			return true
		}
	}
	return false
}
