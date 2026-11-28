// Package ocitest is an in-memory OCI registry for tests: the part of the
// distribution API that package oci uses, and a hook to corrupt what it
// serves.
package ocitest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

type Registry struct {
	*httptest.Server
	mu        sync.Mutex
	blobs     map[string][]byte
	manifests map[string][]byte // repo:tag and repo@digest
	uploads   int
	// Corrupt, when set, replaces a blob's bytes as served (not as stored).
	Corrupt map[string][]byte
	// Down makes every request fail with 503.
	Down bool
}

func New() *Registry {
	r := &Registry{blobs: map[string][]byte{}, manifests: map[string][]byte{}, Corrupt: map[string][]byte{}}
	r.Server = httptest.NewServer(http.HandlerFunc(r.serve))
	return r
}

// Host is host:port, for an oci.Ref.
func (r *Registry) Host() string { return strings.TrimPrefix(r.URL, "http://") }

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func (r *Registry) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	p := strings.TrimPrefix(req.URL.Path, "/v2/")
	switch {
	case strings.Contains(p, "/blobs/uploads/"):
		repo := p[:strings.Index(p, "/blobs/uploads/")]
		if req.Method == http.MethodPost {
			r.uploads++
			w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%d", repo, r.uploads))
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if req.Method == http.MethodPut {
			body, _ := io.ReadAll(req.Body)
			if d := req.URL.Query().Get("digest"); d != digest(body) {
				http.Error(w, "digest mismatch", http.StatusBadRequest)
				return
			}
			r.blobs[digest(body)] = body
			w.WriteHeader(http.StatusCreated)
			return
		}
	case strings.Contains(p, "/blobs/"):
		d := p[strings.LastIndex(p, "/")+1:]
		b, ok := r.blobs[d]
		if !ok {
			http.NotFound(w, req)
			return
		}
		if c, ok := r.Corrupt[d]; ok {
			b = c
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		if req.Method == http.MethodGet {
			w.Write(b)
		}
		return
	case strings.Contains(p, "/manifests/"):
		i := strings.Index(p, "/manifests/")
		key := p[:i] + ":" + p[i+len("/manifests/"):]
		if req.Method == http.MethodPut {
			body, _ := io.ReadAll(req.Body)
			r.manifests[key] = body
			r.manifests[p[:i]+"@"+digest(body)] = body
			w.WriteHeader(http.StatusCreated)
			return
		}
		b, ok := r.manifests[key]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Docker-Content-Digest", digest(b))
		w.Write(b)
		return
	}
	http.Error(w, "not implemented", http.StatusNotImplemented)
}

// SetManifest stores raw manifest bytes under repo:tag, for tests that serve
// a hostile manifest.
func (r *Registry) SetManifest(repo, tag string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.manifests[repo+":"+tag] = b
}

// SetDown makes the registry unreachable, or reachable again.
func (r *Registry) SetDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Down = down
}
