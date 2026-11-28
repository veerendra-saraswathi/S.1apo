// Package manifest reads, checks and writes release manifest v1
// (contracts/release/v1). Check enforces everything the JSON Schema does,
// plus the rules the schema cannot express: that the created instant exists,
// and that no two artifacts share a path, an SBOM, or a name for one os/arch.
package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

// Schema is the value of the manifest's "schema" field.
const Schema = "s1apo.release/v1"

// Manifest is manifest.json. Fields whose zero value is valid are pointers,
// so that a missing field can be told from a zero one.
type Manifest struct {
	Schema      string     `json:"schema"`
	Name        string     `json:"name"`
	Version     string     `json:"version"`
	Created     string     `json:"created"`
	Source      *Source    `json:"source"`
	BuildRecord string     `json:"build_record,omitempty"`
	Requires    *Requires  `json:"requires,omitempty"`
	Artifacts   []Artifact `json:"artifacts"`
}

type Source struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
	Dirty  *bool  `json:"dirty"`
}

type Requires struct {
	Contracts []string `json:"contracts,omitempty"`
}

type Artifact struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Path       string `json:"path"`
	OS         string `json:"os,omitempty"`
	Arch       string `json:"arch,omitempty"`
	Size       *int64 `json:"size"`
	SHA256     string `json:"sha256"`
	SBOM       string `json:"sbom,omitempty"`
	SBOMSHA256 string `json:"sbom_sha256,omitempty"`
}

var (
	reName        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	reVersion     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$`)
	reCreated     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$`)
	reRepo        = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)+$`)
	reCommit      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reBuildRecord = regexp.MustCompile(`^BLD-[A-Z0-9]+-[A-Za-z0-9.]+$`)
	reContract    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}/v[1-9][0-9]{0,3}$`)
	reArtName     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	rePath        = regexp.MustCompile(`^files/[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)
	reSBOM        = regexp.MustCompile(`^sbom/[A-Za-z0-9][A-Za-z0-9._-]{0,254}\.spdx\.json$`)
	reSHA256      = regexp.MustCompile(`^[0-9a-f]{64}$`)

	kinds  = map[string]bool{"binary": true, "image": true, "model": true, "config": true}
	oses   = map[string]bool{"linux": true, "darwin": true}
	arches = map[string]bool{"amd64": true, "arm64": true, "arm": true}
)

// Parse decodes and checks a manifest. Unknown fields, wrong JSON types and
// trailing data are refused.
func Parse(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("manifest: data after the JSON object")
	}
	if err := m.Check(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Marshal writes the manifest as indented JSON with a final newline, after
// checking it. The bytes are what gets signed, so they are written once and
// never re-encoded.
func (m *Manifest) Marshal() ([]byte, error) {
	if err := m.Check(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Check reports the first rule of release manifest v1 the manifest breaks.
func (m *Manifest) Check() error {
	bad := func(format string, a ...any) error { return fmt.Errorf("manifest: "+format, a...) }
	if m.Schema != Schema {
		return bad("schema %q, want %q", m.Schema, Schema)
	}
	if !reName.MatchString(m.Name) {
		return bad("name %q: lowercase letters, digits and hyphens, starting with a letter", m.Name)
	}
	if !reVersion.MatchString(m.Version) {
		return bad("version %q: semantic version without build metadata", m.Version)
	}
	if !reCreated.MatchString(m.Created) {
		return bad("created %q: RFC 3339 in UTC with a Z, seconds, at most six fractional digits", m.Created)
	}
	if _, err := time.Parse(time.RFC3339Nano, m.Created); err != nil {
		return bad("created %q is not a real instant", m.Created)
	}
	if m.Source == nil {
		return bad("source missing")
	}
	if !reRepo.MatchString(m.Source.Repo) {
		return bad("source.repo %q: an https URL with no credentials, query or fragment", m.Source.Repo)
	}
	if !reCommit.MatchString(m.Source.Commit) {
		return bad("source.commit %q: 40 lowercase hex characters", m.Source.Commit)
	}
	if m.Source.Dirty == nil {
		return bad("source.dirty missing")
	}
	if m.BuildRecord != "" && !reBuildRecord.MatchString(m.BuildRecord) {
		return bad("build_record %q", m.BuildRecord)
	}
	if m.Requires != nil {
		seen := map[string]bool{}
		for _, c := range m.Requires.Contracts {
			if !reContract.MatchString(c) {
				return bad("requires.contracts %q: family/vN", c)
			}
			if seen[c] {
				return bad("requires.contracts lists %q twice", c)
			}
			seen[c] = true
		}
	}
	if len(m.Artifacts) == 0 {
		return bad("no artifacts")
	}
	paths, sboms, targets := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, a := range m.Artifacts {
		if err := a.check(); err != nil {
			return bad("artifacts[%d]: %v", i, err)
		}
		if paths[a.Path] {
			return bad("artifacts[%d]: path %q used twice", i, a.Path)
		}
		paths[a.Path] = true
		if a.SBOM != "" {
			if sboms[a.SBOM] {
				return bad("artifacts[%d]: SBOM %q shared with another artifact", i, a.SBOM)
			}
			sboms[a.SBOM] = true
		}
		target := a.Kind + "\x00" + a.Name + "\x00" + a.OS + "\x00" + a.Arch
		if targets[target] {
			return bad("artifacts[%d]: a second %s %q for %s/%s", i, a.Kind, a.Name, a.OS, a.Arch)
		}
		targets[target] = true
	}
	return nil
}

func (a Artifact) check() error {
	if !reArtName.MatchString(a.Name) {
		return fmt.Errorf("name %q", a.Name)
	}
	if !kinds[a.Kind] {
		return fmt.Errorf("kind %q", a.Kind)
	}
	if !rePath.MatchString(a.Path) {
		return fmt.Errorf("path %q: one name under files/", a.Path)
	}
	if a.Kind == "binary" || a.Kind == "image" {
		if !oses[a.OS] || !arches[a.Arch] {
			return fmt.Errorf("a %s needs a known os and arch, got %q/%q", a.Kind, a.OS, a.Arch)
		}
	} else if a.OS != "" || a.Arch != "" {
		return fmt.Errorf("a %s has no os or arch", a.Kind)
	}
	if a.Size == nil || *a.Size < 0 {
		return errors.New("size missing or negative")
	}
	if !reSHA256.MatchString(a.SHA256) {
		return fmt.Errorf("sha256 %q", a.SHA256)
	}
	if (a.SBOM == "") != (a.SBOMSHA256 == "") {
		return errors.New("sbom and sbom_sha256 come together")
	}
	if a.SBOM != "" {
		if !reSBOM.MatchString(a.SBOM) {
			return fmt.Errorf("sbom %q: an .spdx.json file under sbom/", a.SBOM)
		}
		if !reSHA256.MatchString(a.SBOMSHA256) {
			return fmt.Errorf("sbom_sha256 %q", a.SBOMSHA256)
		}
	}
	return nil
}
