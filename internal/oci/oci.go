// Package oci moves a release bundle to and from an OCI registry (the
// distribution spec's HTTP API, which Zot serves), with the standard library
// only, so a node needs no registry tool.
//
// A bundle is stored as one OCI artifact: an image manifest with artifactType
// application/vnd.s1apo.release.v1+json, the empty config, and one layer per
// bundle file whose org.opencontainers.image.title annotation is the file's
// path in the bundle. The tag is the release version, and a tag is written
// once: pushing other content under an existing version is refused.
//
// Nothing pulled is trusted. Pull checks every digest and size and refuses a
// path that is not a bundle path; the caller then verifies the signature with
// bundle.Verify before using any of it.
package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/manifest"
)

const (
	ArtifactType      = "application/vnd.s1apo.release.v1+json"
	ManifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	emptyMediaType    = "application/vnd.oci.empty.v1+json"
	emptyDigest       = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" // "{}"
	titleAnnotation   = "org.opencontainers.image.title"

	// MaxManifestBytes bounds what a node reads before it can check anything.
	MaxManifestBytes = 1 << 20
)

// ErrNotFound is a tag that is not in the registry.
var ErrNotFound = errors.New("not in the registry")

// Descriptor is an OCI content descriptor.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Data        string            `json:"data,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Manifest is an OCI image manifest carrying a bundle.
type Manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        Descriptor        `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// Ref names a release in a registry: host[:port]/repository:tag.
type Ref struct {
	Host, Repo, Tag string
}

var (
	reRepo = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	reTag  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	// a bundle path, as bundle.Verify accepts them; anything else in a pulled
	// artifact is refused before it is written
	reBundlePath = regexp.MustCompile(`^(manifest\.json|manifest\.sigstore\.json|files/[A-Za-z0-9][A-Za-z0-9._-]{0,254}|sbom/[A-Za-z0-9][A-Za-z0-9._-]{0,254}\.spdx\.json)$`)
)

// ParseRef reads host[:port]/repo:tag.
func ParseRef(s string) (Ref, error) {
	slash := strings.IndexByte(s, '/')
	colon := strings.LastIndexByte(s, ':')
	if slash <= 0 || colon < slash {
		return Ref{}, fmt.Errorf("oci: reference %q: want host/repository:tag", s)
	}
	r := Ref{Host: s[:slash], Repo: s[slash+1 : colon], Tag: s[colon+1:]}
	if !reRepo.MatchString(r.Repo) || !reTag.MatchString(r.Tag) {
		return Ref{}, fmt.Errorf("oci: reference %q: bad repository or tag", s)
	}
	return r, nil
}

func (r Ref) String() string { return r.Host + "/" + r.Repo + ":" + r.Tag }

// Client talks to one registry.
type Client struct {
	HTTP *http.Client
	// PlainHTTP allows http://, for a registry on localhost only.
	PlainHTTP bool
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) base(host string) (*url.URL, error) {
	scheme := "https"
	if c.PlainHTTP {
		h := host
		if i := strings.LastIndexByte(h, ':'); i >= 0 {
			h = h[:i]
		}
		if h != "localhost" && h != "127.0.0.1" && h != "[::1]" && !strings.HasSuffix(h, ".localhost") {
			return nil, fmt.Errorf("oci: plain http to %s refused: only a registry on localhost may skip TLS", host)
		}
		scheme = "http"
	}
	return url.Parse(scheme + "://" + host + "/v2/")
}

func (c *Client) do(ctx context.Context, method, u string, body io.Reader, size int64, header map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	return c.http().Do(req)
}

func drain(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
}

func statusErr(what string, resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	return fmt.Errorf("oci: %s: %s %s", what, resp.Status, strings.TrimSpace(string(b)))
}

// Resolve returns the digest of the manifest the tag names, or "" if the tag
// does not exist.
func (c *Client) Resolve(ctx context.Context, r Ref) (string, error) {
	m, digest, err := c.fetchManifest(ctx, r)
	if err != nil || m == nil {
		return "", err
	}
	return digest, nil
}

// fetchManifest returns nil, "", nil for a tag that does not exist. The digest
// is computed from the bytes received, never taken from a header.
func (c *Client) fetchManifest(ctx context.Context, r Ref) (*Manifest, string, error) {
	base, err := c.base(r.Host)
	if err != nil {
		return nil, "", err
	}
	u := base.JoinPath(r.Repo, "manifests", r.Tag).String()
	resp, err := c.do(ctx, http.MethodGet, u, nil, 0, map[string]string{"Accept": ManifestMediaType})
	if err != nil {
		return nil, "", fmt.Errorf("oci: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		drain(resp)
		return nil, "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", statusErr("manifest "+r.String(), resp)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > MaxManifestBytes {
		return nil, "", errors.New("oci: manifest larger than 1 MiB")
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, "", fmt.Errorf("oci: manifest: %w", err)
	}
	if m.SchemaVersion != 2 || m.MediaType != ManifestMediaType || m.ArtifactType != ArtifactType {
		return nil, "", fmt.Errorf("oci: %s is not an S.1apo release (artifactType %q)", r, m.ArtifactType)
	}
	h := sha256.Sum256(data)
	return &m, "sha256:" + hex.EncodeToString(h[:]), nil
}

// Push uploads a bundle directory that has already been verified, under
// r.Tag. It returns the manifest digest. Pushing the same content again is a
// no-op; pushing other content under an existing tag is refused.
func (c *Client) Push(ctx context.Context, r Ref, dir string, rel *manifest.Manifest) (string, error) {
	paths, err := bundlePaths(dir)
	if err != nil {
		return "", err
	}
	m := Manifest{
		SchemaVersion: 2, MediaType: ManifestMediaType, ArtifactType: ArtifactType,
		Config: Descriptor{MediaType: emptyMediaType, Digest: emptyDigest, Size: 2, Data: "e30="},
		Annotations: map[string]string{
			"org.opencontainers.image.version":  rel.Version,
			"org.opencontainers.image.revision": rel.Source.Commit,
			"org.opencontainers.image.source":   rel.Source.Repo,
			"org.opencontainers.image.created":  rel.Created,
		},
	}
	if err := c.pushBlob(ctx, r, emptyDigest, []byte("{}")); err != nil {
		return "", err
	}
	for _, p := range paths {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			return "", err
		}
		h := sha256.Sum256(data)
		d := "sha256:" + hex.EncodeToString(h[:])
		if err := c.pushBlob(ctx, r, d, data); err != nil {
			return "", err
		}
		mt := "application/octet-stream"
		switch p {
		case bundle.ManifestFile:
			mt = "application/vnd.s1apo.release.manifest.v1+json"
		case bundle.SignatureFile:
			mt = "application/vnd.dev.sigstore.bundle.v0.3+json"
		}
		m.Layers = append(m.Layers, Descriptor{MediaType: mt, Digest: d, Size: int64(len(data)),
			Annotations: map[string]string{titleAnnotation: p}})
	}
	body, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(h[:])

	existing, err := c.Resolve(ctx, r)
	if err != nil {
		return "", err
	}
	if existing == digest {
		return digest, nil
	}
	if existing != "" {
		return "", fmt.Errorf("oci: %s already holds other content (%s); a version is released once", r, existing)
	}
	base, err := c.base(r.Host)
	if err != nil {
		return "", err
	}
	resp, err := c.do(ctx, http.MethodPut, base.JoinPath(r.Repo, "manifests", r.Tag).String(),
		bytes.NewReader(body), int64(len(body)), map[string]string{"Content-Type": ManifestMediaType})
	if err != nil {
		return "", fmt.Errorf("oci: %w", err)
	}
	if resp.StatusCode != http.StatusCreated {
		return "", statusErr("put manifest", resp)
	}
	drain(resp)
	return digest, nil
}

func (c *Client) pushBlob(ctx context.Context, r Ref, digest string, data []byte) error {
	base, err := c.base(r.Host)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodHead, base.JoinPath(r.Repo, "blobs", digest).String(), nil, 0, nil)
	if err != nil {
		return fmt.Errorf("oci: %w", err)
	}
	drain(resp)
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	resp, err = c.do(ctx, http.MethodPost, base.JoinPath(r.Repo, "blobs", "uploads").String()+"/", nil, 0, nil)
	if err != nil {
		return fmt.Errorf("oci: %w", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		return statusErr("start upload", resp)
	}
	drain(resp)
	loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
	if err != nil || resp.Header.Get("Location") == "" {
		return errors.New("oci: upload has no Location")
	}
	q := loc.Query()
	q.Set("digest", digest)
	loc.RawQuery = q.Encode()
	resp, err = c.do(ctx, http.MethodPut, loc.String(), bytes.NewReader(data), int64(len(data)),
		map[string]string{"Content-Type": "application/octet-stream"})
	if err != nil {
		return fmt.Errorf("oci: %w", err)
	}
	if resp.StatusCode != http.StatusCreated {
		return statusErr("upload "+digest, resp)
	}
	drain(resp)
	return nil
}

// Pull downloads the release r names into dir, which must not exist, and
// returns the manifest digest. Each file's digest and size are checked as it
// is written. The bundle's signature is not checked here: call bundle.Verify.
func (c *Client) Pull(ctx context.Context, r Ref, dir string) (string, error) {
	m, digest, err := c.fetchManifest(ctx, r)
	if err != nil {
		return "", err
	}
	if m == nil {
		return "", fmt.Errorf("oci: %s does not exist: %w", r, ErrNotFound)
	}
	seen := map[string]bool{}
	for _, l := range m.Layers {
		p := l.Annotations[titleAnnotation]
		if !reBundlePath.MatchString(p) {
			return "", fmt.Errorf("oci: layer path %q is not a bundle path", p)
		}
		if seen[p] {
			return "", fmt.Errorf("oci: layer path %q twice", p)
		}
		seen[p] = true
		if !strings.HasPrefix(l.Digest, "sha256:") || l.Size < 0 {
			return "", fmt.Errorf("oci: layer %q: digest %q", p, l.Digest)
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", err
	}
	base, err := c.base(r.Host)
	if err != nil {
		return "", err
	}
	for _, l := range m.Layers {
		p := l.Annotations[titleAnnotation]
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err
		}
		if err := c.fetchBlob(ctx, base.JoinPath(r.Repo, "blobs", l.Digest).String(), l, dst); err != nil {
			return "", fmt.Errorf("oci: %s: %w", p, err)
		}
	}
	return digest, nil
}

func (c *Client) fetchBlob(ctx context.Context, u string, l Descriptor, dst string) error {
	resp, err := c.do(ctx, http.MethodGet, u, nil, 0, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return statusErr("blob", resp)
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, l.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != l.Size {
		return fmt.Errorf("got %d bytes, want %d", n, l.Size)
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != l.Digest {
		return fmt.Errorf("digest %s, want %s", got, l.Digest)
	}
	return nil
}

// bundlePaths lists a bundle's files in a fixed order.
func bundlePaths(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if !reBundlePath.MatchString(rel) {
			return fmt.Errorf("oci: %s is not a bundle path", rel)
		}
		out = append(out, rel)
		return nil
	})
	sort.Strings(out)
	return out, err
}
