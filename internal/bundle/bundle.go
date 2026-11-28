// Package bundle builds a release bundle directory and verifies one.
//
// A bundle is a directory:
//
//	manifest.json            release manifest v1 (contracts/release/v1)
//	manifest.sigstore.json   the signature over manifest.json's exact bytes
//	files/<artifact>         every artifact, one level deep
//	sbom/<artifact>.spdx.json
//
// Build writes everything except the signature, which the release key's
// holder adds with cosign. Verify accepts a bundle only when the signature
// checks, the manifest is valid, every listed file is present with its size
// and hash, and nothing unlisted is present.
package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/manifest"
	"github.com/veerendra-saraswathi/S.1apo/internal/sbom"
	"github.com/veerendra-saraswathi/S.1apo/internal/sig"
)

const (
	ManifestFile  = "manifest.json"
	SignatureFile = "manifest.sigstore.json"
)

// Options describe one release.
type Options struct {
	Name, Version, Repo, BuildRecord string
	Contracts                        []string
	Binaries                         []string // Go binaries; os, arch and commit are read from each
	Configs, Models                  []string
	// Commit and Dirty are needed only when no binary records its commit.
	// When a binary does, Commit must agree with it or be empty.
	Commit     string
	Dirty      bool
	AllowDirty bool
	Created    time.Time
	Out        string // must not exist yet
}

// Build writes an unsigned bundle to o.Out and returns its manifest.
func Build(o Options) (*manifest.Manifest, error) {
	if _, err := os.Lstat(o.Out); err == nil {
		return nil, fmt.Errorf("bundle: %s already exists; a bundle is written once", o.Out)
	}
	if len(o.Binaries)+len(o.Configs)+len(o.Models) == 0 {
		return nil, errors.New("bundle: nothing to bundle")
	}
	created := o.Created.UTC().Truncate(time.Second).Format(time.RFC3339)
	commit, dirty := o.Commit, o.Dirty

	type item struct {
		src  string
		art  manifest.Artifact
		sbom []byte
	}
	var items []item
	for _, src := range o.Binaries {
		b, err := sbom.Read(src)
		if err != nil {
			return nil, err
		}
		if b.HasVCS {
			if commit != "" && commit != b.Commit {
				return nil, fmt.Errorf("bundle: %s was built from %s, not %s", src, b.Commit, commit)
			}
			commit = b.Commit
			dirty = dirty || b.Modified
		}
		name := path.Base(b.Info.Path)
		art := manifest.Artifact{Name: name, Kind: "binary", OS: b.OS, Arch: b.Arch,
			Path: "files/" + name + "-" + b.OS + "-" + b.Arch}
		doc, err := sbom.SPDX(src, name, created)
		if err != nil {
			return nil, err
		}
		art.SBOM = "sbom/" + name + "-" + b.OS + "-" + b.Arch + ".spdx.json"
		items = append(items, item{src, art, doc})
	}
	for _, group := range []struct {
		kind string
		srcs []string
	}{{"config", o.Configs}, {"model", o.Models}} {
		for _, src := range group.srcs {
			base := filepath.Base(src)
			items = append(items, item{src: src, art: manifest.Artifact{
				Name: strings.ToLower(base), Kind: group.kind, Path: "files/" + base}})
		}
	}
	if commit == "" {
		return nil, errors.New("bundle: no binary records its commit (built with -buildvcs=false, or no binaries); pass the commit the files came from")
	}
	if dirty && !o.AllowDirty {
		return nil, errors.New("bundle: built from a tree with uncommitted changes; commit first, or allow a dirty development bundle")
	}

	m := &manifest.Manifest{
		Schema: manifest.Schema, Name: o.Name, Version: o.Version, Created: created,
		Source:      &manifest.Source{Repo: o.Repo, Commit: commit, Dirty: &dirty},
		BuildRecord: o.BuildRecord,
	}
	if len(o.Contracts) > 0 {
		m.Requires = &manifest.Requires{Contracts: o.Contracts}
	}
	for _, it := range items {
		m.Artifacts = append(m.Artifacts, it.art)
	}
	// Check the manifest's form before writing anything; sizes and hashes are
	// placeholders until the files are copied.
	placeholder := int64(0)
	for i := range m.Artifacts {
		m.Artifacts[i].Size, m.Artifacts[i].SHA256 = &placeholder, strings.Repeat("0", 64)
		if m.Artifacts[i].SBOM != "" {
			m.Artifacts[i].SBOMSHA256 = strings.Repeat("0", 64)
		}
	}
	if err := m.Check(); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}

	if err := os.MkdirAll(filepath.Join(o.Out, "files"), 0o755); err != nil {
		return nil, err
	}
	for i, it := range items {
		a := &m.Artifacts[i]
		mode := fs.FileMode(0o644)
		if a.Kind == "binary" {
			mode = 0o755
		}
		size, sum, err := copyFile(it.src, filepath.Join(o.Out, filepath.FromSlash(a.Path)), mode)
		if err != nil {
			return nil, err
		}
		a.Size, a.SHA256 = &size, sum
		if it.sbom != nil {
			if err := os.MkdirAll(filepath.Join(o.Out, "sbom"), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(o.Out, filepath.FromSlash(a.SBOM)), it.sbom, 0o644); err != nil {
				return nil, err
			}
			h := sha256.Sum256(it.sbom)
			a.SBOMSHA256 = hex.EncodeToString(h[:])
		}
	}
	data, err := m.Marshal()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(o.Out, ManifestFile), data, 0o644); err != nil {
		return nil, err
	}
	return m, nil
}

// Verify checks a signed bundle against the release public key (PEM) and
// returns its manifest. Nothing in the bundle is trusted until the signature
// over manifest.json has checked.
func Verify(dir string, pemKey []byte) (*manifest.Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	signature, err := os.ReadFile(filepath.Join(dir, SignatureFile))
	if err != nil {
		return nil, fmt.Errorf("bundle: unsigned: %w", err)
	}
	if err := sig.Verify(data, signature, pemKey); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	m, err := manifest.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	return m, checkContents(dir, m)
}

// checkContents holds the directory to the manifest: every listed file
// present, regular, with its size and hash; nothing else present.
func checkContents(dir string, m *manifest.Manifest) error {
	want := map[string]struct {
		size int64 // -1: size not recorded (SBOMs)
		sum  string
	}{}
	for _, a := range m.Artifacts {
		want[a.Path] = struct {
			size int64
			sum  string
		}{*a.Size, a.SHA256}
		if a.SBOM != "" {
			want[a.SBOM] = struct {
				size int64
				sum  string
			}{-1, a.SBOMSHA256}
		}
	}
	seen := map[string]bool{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if rel == "files" || rel == "sbom" {
				return nil
			}
			return fmt.Errorf("bundle: unlisted directory %s", rel)
		}
		if rel == ManifestFile || rel == SignatureFile {
			if !d.Type().IsRegular() {
				return fmt.Errorf("bundle: %s is not a regular file", rel)
			}
			return nil
		}
		w, ok := want[rel]
		if !ok {
			return fmt.Errorf("bundle: unlisted file %s", rel)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("bundle: %s is not a regular file (a link or device is never part of a bundle)", rel)
		}
		size, sum, err := hashFile(p)
		if err != nil {
			return err
		}
		if w.size >= 0 && size != w.size {
			return fmt.Errorf("bundle: %s is %d bytes, the manifest says %d", rel, size, w.size)
		}
		if sum != w.sum {
			return fmt.Errorf("bundle: %s has sha256 %s, the manifest says %s", rel, sum, w.sum)
		}
		seen[rel] = true
		return nil
	})
	if err != nil {
		return err
	}
	for p := range want {
		if !seen[p] {
			return fmt.Errorf("bundle: %s is listed but missing", p)
		}
	}
	return nil
}

func copyFile(src, dst string, mode fs.FileMode) (int64, string, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, "", err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func hashFile(p string) (int64, string, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
