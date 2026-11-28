// Package hub holds what every node should run, hears what each one does
// run, and says where they differ.
//
// Two kinds of caller, told apart by their verified certificate (see pki):
//
//	operator  GET /v1/nodes                  the fleet: desired vs reported, per node
//	          PUT /v1/nodes/{id}/desired     {"name","version"}: what the node should run
//	          GET /v1/audit                  the audit log, verified
//	node      POST /v1/checkin               its status in; its assignment out
//
// Setting desired state is where the hub earns its place: it pulls the
// release, verifies its signature with the release key and checks it has a
// binary for that node's os/arch, then pins the digest. A node is told the
// digest as well as the tag, and refuses a tag that resolves to anything
// else. A node can report only for itself: its id is its certificate's name.
//
// Every change goes to the hash-chained audit log: desired.set,
// desired.refused, node.enrolled, node.release_changed, node.refused.
package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/audit"
	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
)

// Assignment is what the hub tells a node to run.
type Assignment struct {
	Ref     string `json:"ref"`    // host/repo:tag, as the node reaches the registry
	Digest  string `json:"digest"` // the manifest digest the hub verified
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Desired is an assignment and how it was decided.
type Desired struct {
	Assignment
	Commit string `json:"commit"`
	Dirty  bool   `json:"dirty"`
	SetBy  string `json:"set_by"`
	SetAt  string `json:"set_at"`
}

// Reported is the part of an agent's status the hub reads. The full status
// is kept as sent.
type Reported struct {
	Node    string `json:"node"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Current *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Digest  string `json:"digest"`
	} `json:"current"`
	Process struct {
		Running bool `json:"running"`
		Healthy bool `json:"healthy"`
	} `json:"process"`
	LastError string   `json:"last_error"`
	Refused   []string `json:"refused"`
}

// Node is one node's record.
type Node struct {
	ID       string          `json:"id"`
	Desired  *Desired        `json:"desired,omitempty"`
	Reported json.RawMessage `json:"reported,omitempty"`
	LastSeen string          `json:"last_seen,omitempty"`
	Enrolled string          `json:"enrolled"`
}

// NodeView is a node as an operator sees it, with its state worked out.
type NodeView struct {
	Node
	State string `json:"state"` // unassigned, updating, in_sync, unhealthy, refused, stale
	Note  string `json:"note,omitempty"`
}

// Config is a hub's configuration.
type Config struct {
	StateDir string
	// RegistryForNodes is the registry host[:port] as nodes reach it, put in
	// the refs the hub hands out. Registry is how the hub itself reaches it.
	Registry, RegistryForNodes string
	Client                     *oci.Client
	Key                        []byte // release public key, PEM
	StaleAfter                 time.Duration
	Log                        *log.Logger
	Now                        func() time.Time
}

// Hub is the service.
type Hub struct {
	cfg   Config
	audit *audit.Log

	mu    sync.Mutex
	nodes map[string]*Node
}

var reNodeID = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// New opens the hub's state and audit log in cfg.StateDir.
func New(cfg Config) (*Hub, error) {
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = time.Minute
	}
	if cfg.Log == nil {
		cfg.Log = log.New(os.Stderr, "s1apo-hub ", log.LstdFlags|log.LUTC)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RegistryForNodes == "" {
		cfg.RegistryForNodes = cfg.Registry
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	a, err := audit.Open(filepath.Join(cfg.StateDir, "audit.jsonl"))
	if err != nil {
		return nil, err
	}
	h := &Hub{cfg: cfg, audit: a, nodes: map[string]*Node{}}
	b, err := os.ReadFile(h.statePath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &h.nodes); err != nil {
			return nil, fmt.Errorf("hub: state: %w", err)
		}
	}
	return h, nil
}

func (h *Hub) Close() error { return h.audit.Close() }

func (h *Hub) statePath() string { return filepath.Join(h.cfg.StateDir, "nodes.json") }

// save writes the state; the caller holds h.mu.
func (h *Hub) save() error {
	b, err := json.MarshalIndent(h.nodes, "", "  ")
	if err != nil {
		return err
	}
	tmp := h.statePath() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.statePath())
}

func (h *Hub) now() string { return h.cfg.Now().UTC().Format(time.RFC3339) }

// Handler serves the API. The caller's identity comes from r.TLS.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/checkin", h.only(pki.KindNode, h.checkin))
	mux.HandleFunc("GET /v1/nodes", h.only(pki.KindOperator, h.listNodes))
	mux.HandleFunc("PUT /v1/nodes/{id}/desired", h.only(pki.KindOperator, h.setDesired))
	mux.HandleFunc("GET /v1/audit", h.only(pki.KindOperator, h.readAudit))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	return mux
}

type handler func(w http.ResponseWriter, r *http.Request, id pki.Identity)

func (h *Hub) only(kind string, next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := pki.IdentityOf(r.TLS)
		if err != nil {
			httpError(w, http.StatusUnauthorized, err.Error())
			return
		}
		if id.Kind != kind {
			httpError(w, http.StatusForbidden, fmt.Sprintf("%s may not call %s %s", id, r.Method, r.URL.Path))
			return
		}
		next(w, r, id)
	}
}

func (h *Hub) checkin(w http.ResponseWriter, r *http.Request, id pki.Identity) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	var rep Reported
	if err := json.Unmarshal(raw, &rep); err != nil {
		httpError(w, http.StatusBadRequest, "status: "+err.Error())
		return
	}
	if rep.Node != id.Name {
		httpError(w, http.StatusForbidden, fmt.Sprintf("%s may report only for itself, not %q", id, rep.Node))
		return
	}
	actor := id.String()
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.nodes[id.Name]
	if !ok {
		n = &Node{ID: id.Name, Enrolled: h.now()}
		h.nodes[id.Name] = n
		h.log(actor, "node.enrolled", id.Name, map[string]string{"os": rep.OS, "arch": rep.Arch})
	}
	var prev Reported
	if n.Reported != nil {
		json.Unmarshal(n.Reported, &prev)
	}
	if digestOf(rep) != digestOf(prev) && rep.Current != nil {
		h.log(actor, "node.release_changed", id.Name, map[string]string{
			"from": versionOf(prev), "to": rep.Current.Version, "digest": rep.Current.Digest})
	}
	if len(rep.Refused) > len(prev.Refused) {
		h.log(actor, "node.refused", id.Name, map[string]any{"digest": rep.Refused[len(rep.Refused)-1], "error": rep.LastError})
	}
	n.Reported, n.LastSeen = raw, h.now()
	if err := h.save(); err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var out *Assignment
	if n.Desired != nil {
		a := n.Desired.Assignment
		out = &a
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignment": out})
}

func digestOf(r Reported) string {
	if r.Current == nil {
		return ""
	}
	return r.Current.Digest
}

func versionOf(r Reported) string {
	if r.Current == nil {
		return ""
	}
	return r.Current.Version
}

// log appends to the audit log; a failure is logged, never silently dropped.
func (h *Hub) log(actor, action, target string, detail any) {
	if _, err := h.audit.Append(actor, action, target, detail); err != nil {
		h.cfg.Log.Printf("AUDIT WRITE FAILED: %s %s %s: %v", actor, action, target, err)
	}
}

// SetRequest is the body of PUT /v1/nodes/{id}/desired.
type SetRequest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (h *Hub) setDesired(w http.ResponseWriter, r *http.Request, id pki.Identity) {
	node := r.PathValue("id")
	var req SetRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := h.SetDesired(r.Context(), id.String(), node, req.Name, req.Version)
	if err != nil {
		code := http.StatusUnprocessableEntity
		var nf notFound
		if errors.As(err, &nf) {
			code = http.StatusNotFound
		}
		httpError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

type notFound struct{ error }

// SetDesired verifies name@version and assigns it to node. The release is
// pulled and verified now, so a node is never pointed at something that
// does not verify, and the digest is pinned.
func (h *Hub) SetDesired(ctx context.Context, actor, node, name, version string) (*Desired, error) {
	refuse := func(err error) (*Desired, error) {
		h.mu.Lock()
		h.log(actor, "desired.refused", node, map[string]string{"name": name, "version": version, "error": err.Error()})
		h.mu.Unlock()
		return nil, err
	}
	h.mu.Lock()
	n, ok := h.nodes[node]
	var rep Reported
	if ok && n.Reported != nil {
		json.Unmarshal(n.Reported, &rep)
	}
	h.mu.Unlock()
	if !reNodeID.MatchString(node) {
		return refuse(fmt.Errorf("node id %q", node))
	}
	if !ok {
		return refuse(notFound{fmt.Errorf("node %s has never checked in", node)})
	}
	ref, err := oci.ParseRef(h.cfg.Registry + "/s1apo/" + name + ":" + version)
	if err != nil {
		return refuse(err)
	}
	stage, err := os.MkdirTemp(h.cfg.StateDir, "verify-")
	if err != nil {
		return refuse(err)
	}
	defer os.RemoveAll(stage)
	dir := filepath.Join(stage, "b")
	digest, err := h.cfg.Client.Pull(ctx, ref, dir)
	if err != nil {
		return refuse(err)
	}
	m, err := bundle.Verify(dir, h.cfg.Key)
	if err != nil {
		return refuse(err)
	}
	if m.Name != name || m.Version != version {
		return refuse(fmt.Errorf("%s holds %s %s", ref, m.Name, m.Version))
	}
	if rep.OS != "" {
		found := false
		for _, a := range m.Artifacts {
			if a.Kind == "binary" && a.OS == rep.OS && a.Arch == rep.Arch {
				found = true
			}
		}
		if !found {
			return refuse(fmt.Errorf("%s %s has no binary for %s, which is %s/%s", name, version, node, rep.OS, rep.Arch))
		}
	}
	nodeRef := oci.Ref{Host: h.cfg.RegistryForNodes, Repo: ref.Repo, Tag: ref.Tag}
	d := &Desired{
		Assignment: Assignment{Ref: nodeRef.String(), Digest: digest, Name: m.Name, Version: m.Version},
		Commit:     m.Source.Commit, Dirty: *m.Source.Dirty, SetBy: actor, SetAt: h.now(),
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var from string
	if n.Desired != nil {
		from = n.Desired.Version
	}
	n.Desired = d
	if err := h.save(); err != nil {
		return nil, err
	}
	h.log(actor, "desired.set", node, map[string]string{"from": from, "to": version, "digest": digest, "commit": m.Source.Commit})
	return d, nil
}

// Nodes returns every node with its state worked out, sorted by id.
func (h *Hub) Nodes() []NodeView {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	out := make([]NodeView, 0, len(h.nodes))
	for _, n := range h.nodes {
		v := NodeView{Node: *n}
		var rep Reported
		json.Unmarshal(n.Reported, &rep)
		seen, _ := time.Parse(time.RFC3339, n.LastSeen)
		switch {
		case n.Desired == nil:
			v.State = "unassigned"
		case contains(rep.Refused, n.Desired.Digest):
			v.State, v.Note = "refused", rep.LastError
		case digestOf(rep) == n.Desired.Digest && rep.Process.Healthy:
			v.State = "in_sync"
		case digestOf(rep) == n.Desired.Digest:
			v.State = "unhealthy"
		default:
			v.State = "updating"
			if rep.LastError != "" {
				v.Note = rep.LastError
			}
		}
		if now.Sub(seen) > h.cfg.StaleAfter {
			v.Note = fmt.Sprintf("%s; last seen %s ago", v.State, now.Sub(seen).Round(time.Second))
			v.State = "stale"
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func (h *Hub) listNodes(w http.ResponseWriter, r *http.Request, id pki.Identity) {
	writeJSON(w, http.StatusOK, h.Nodes())
}

func (h *Hub) readAudit(w http.ResponseWriter, r *http.Request, id pki.Identity) {
	entries, err := audit.Read(filepath.Join(h.cfg.StateDir, "audit.jsonl"))
	if err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	seq, head := h.audit.Head()
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "seq": seq, "head": head})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
