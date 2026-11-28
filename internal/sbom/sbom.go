// Package sbom writes an SPDX 2.3 JSON SBOM for a Go binary from the build
// information the Go toolchain embeds in it: the main module, the commit, the
// toolchain version and every dependency module with its checksum.
//
// It covers Go binaries only. Images and models will need syft (D1 and later).
package sbom

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Build is what the toolchain recorded about how a binary was built.
type Build struct {
	Info     *buildinfo.BuildInfo
	OS, Arch string
	Commit   string // vcs.revision, empty if not recorded
	Modified bool   // vcs.modified
	HasVCS   bool
}

// Read opens a Go binary and returns its build information.
func Read(path string) (*Build, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sbom: %s is not a Go binary with build info: %w", path, err)
	}
	b := &Build{Info: info}
	for _, s := range info.Settings {
		switch s.Key {
		case "GOOS":
			b.OS = s.Value
		case "GOARCH":
			b.Arch = s.Value
		case "vcs.revision":
			b.Commit, b.HasVCS = s.Value, true
		case "vcs.modified":
			b.Modified = s.Value == "true"
		}
	}
	return b, nil
}

type doc struct {
	SPDXVersion       string         `json:"spdxVersion"`
	DataLicense       string         `json:"dataLicense"`
	SPDXID            string         `json:"SPDXID"`
	Name              string         `json:"name"`
	DocumentNamespace string         `json:"documentNamespace"`
	CreationInfo      creationInfo   `json:"creationInfo"`
	Packages          []pkg          `json:"packages"`
	Relationships     []relationship `json:"relationships"`
}

type creationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type pkg struct {
	Name             string        `json:"name"`
	SPDXID           string        `json:"SPDXID"`
	VersionInfo      string        `json:"versionInfo,omitempty"`
	DownloadLocation string        `json:"downloadLocation"`
	FilesAnalyzed    bool          `json:"filesAnalyzed"`
	Checksums        []checksum    `json:"checksums,omitempty"`
	ExternalRefs     []externalRef `json:"externalRefs,omitempty"`
	Comment          string        `json:"comment,omitempty"`
}

type checksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type externalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type relationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

// SPDX returns the SBOM for the binary at path, installed under name.
// created is the manifest's created time, so the same inputs give the same
// bytes.
func SPDX(path, name, created string) ([]byte, error) {
	b, err := Read(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])

	main := b.Info.Main
	version := b.Commit
	if version == "" {
		version = main.Version
	}
	d := doc{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              name,
		DocumentNamespace: "https://github.com/veerendra-saraswathi/S.1apo/spdx/" + name + "-" + hexSum,
		CreationInfo:      creationInfo{Created: created, Creators: []string{"Tool: s1apo-bundle"}},
	}
	d.Packages = append(d.Packages, pkg{
		Name: name, SPDXID: "SPDXRef-Binary", VersionInfo: version,
		DownloadLocation: "NOASSERTION",
		Checksums:        []checksum{{"SHA256", hexSum}},
		Comment:          fmt.Sprintf("Go binary for %s/%s, package %s", b.OS, b.Arch, b.Info.Path),
	}, pkg{
		Name: main.Path, SPDXID: "SPDXRef-Main", VersionInfo: version,
		DownloadLocation: "NOASSERTION",
		ExternalRefs:     []externalRef{purl(main.Path, version)},
	}, pkg{
		Name: "golang.org/toolchain", SPDXID: "SPDXRef-Toolchain",
		VersionInfo:      strings.TrimPrefix(b.Info.GoVersion, "go"),
		DownloadLocation: "https://go.dev/dl/",
		Comment:          "The Go standard library and runtime compiled into the binary",
	})
	d.Relationships = []relationship{
		{"SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Binary"},
		{"SPDXRef-Binary", "GENERATED_FROM", "SPDXRef-Main"},
		{"SPDXRef-Binary", "DEPENDS_ON", "SPDXRef-Toolchain"},
	}
	for i, dep := range b.Info.Deps {
		m := dep
		if m.Replace != nil {
			m = m.Replace
		}
		id := fmt.Sprintf("SPDXRef-Dep-%d", i+1)
		p := pkg{
			Name: m.Path, SPDXID: id, VersionInfo: m.Version,
			DownloadLocation: "NOASSERTION",
			ExternalRefs:     []externalRef{purl(m.Path, m.Version)},
		}
		if m.Sum != "" {
			p.Comment = "go.sum " + m.Sum
		}
		d.Packages = append(d.Packages, p)
		d.Relationships = append(d.Relationships, relationship{"SPDXRef-Binary", "DEPENDS_ON", id})
	}
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func purl(path, version string) externalRef {
	loc := "pkg:golang/" + path
	if version != "" {
		loc += "@" + version
	}
	return externalRef{"PACKAGE-MANAGER", "purl", loc}
}
