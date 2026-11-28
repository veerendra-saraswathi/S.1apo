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
// Desired state is what an operator wants; it reaches the node only when the
// rollout policy (policy.go, policies/s1apo/rollout.rego) has nothing to deny
// or hold. Until then the node is handed what it was last released, and the
// fleet view says why: held, with the policy's reasons.
//
// Every change goes to the hash-chained audit log: desired.set,
// desired.refused, rollout.held, rollout.released, node.enrolled,
// node.release_changed, node.refused.
package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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
	Commit      string    `json:"commit"`
	Dirty       bool      `json:"dirty"`
	BuildRecord string    `json:"build_record,omitempty"`
	Contracts   []string  `json:"contracts,omitempty"`
	Override    *Override `json:"override,omitempty"`
	SetBy       string    `json:"set_by"`
	SetAt       string    `json:"set_at"`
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
	LastError string          `json:"last_error"`
	Refused   []string        `json:"refused"`
	Facts     json.RawMessage `json:"facts"`
	// RolledBack lists releases the node tried, found unhealthy and left.
	RolledBack []struct {
		Digest  string `json:"digest"`
		Version string `json:"version"`
		To      string `json:"to"`
		Reason  string `json:"reason"`
	} `json:"rolled_back"`
}

// Node is one node's record.
type Node struct {
	ID      string   `json:"id"`
	Desired *Desired `json:"desired,omitempty"`
	// Released is what the node was last handed; it differs from Desired
	// while the policy holds the change back, and Hold or Deny says why.
	Released  *Desired        `json:"released,omitempty"`
	Hold      []Reason        `json:"hold,omitempty"`
	Deny      []Reason        `json:"deny,omitempty"`
	HeldSince string          `json:"held_since,omitempty"`
	Reported  json.RawMessage `json:"reported,omitempty"`
	LastSeen  string          `json:"last_seen,omitempty"`
	Enrolled  string          `json:"enrolled"`
}

// NodeView is a node as an operator sees it, with its state worked out.
type NodeView struct {
	Node
	State string `json:"state"` // unassigned, held, denied, updating, in_sync, unhealthy, rolled_back, refused, stale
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
	// Policy gates every change; nil lets every change through (tests and
	// development only: s1apo-hub requires one unless told otherwise).
	Policy Policy
	Site   Site
	// S2, when set, joins the hub to S2 (s2sync.go). With RequireS2Approval
	// an operator certificate can no longer set desired state directly:
	// changes come only from requests approved in S2.
	S2                *S2
	RequireS2Approval bool
	Log               *log.Logger
	Now               func() time.Time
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
	if len(rep.RolledBack) > len(prev.RolledBack) {
		rb := rep.RolledBack[len(rep.RolledBack)-1]
		h.log(actor, "node.rolled_back", id.Name, map[string]string{
			"from": rb.Version, "to": rb.To, "digest": rb.Digest, "reason": rb.Reason})
	}
	if len(rep.Refused) > len(prev.Refused) && (len(rep.RolledBack) == len(prev.RolledBack)) {
		h.log(actor, "node.refused", id.Name, map[string]any{"digest": rep.Refused[len(rep.Refused)-1], "error": rep.LastError})
	}
	n.Reported, n.LastSeen = raw, h.now()
	desired := n.Desired
	needsDecision := desired != nil && digestOf(rep) != desired.Digest &&
		(n.Released == nil || n.Released.Digest != desired.Digest)
	h.mu.Unlock()

	// The policy is asked without the lock held: it is a network call.
	var dec Decision
	var decErr error
	if needsDecision {
		dec, decErr = h.decide(r.Context(), id.Name, desired, rep)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if n.Desired == desired && desired != nil {
		switch {
		case digestOf(rep) == desired.Digest:
			n.Released, n.Hold, n.Deny, n.HeldSince = desired, nil, nil, ""
		case needsDecision && decErr != nil:
			h.holdLocked(n, Decision{Hold: []Reason{{Code: "policy_unavailable", Msg: decErr.Error()}}})
		case needsDecision && !dec.Clear():
			h.holdLocked(n, dec)
		case needsDecision:
			n.Released, n.Hold, n.Deny, n.HeldSince = desired, nil, nil, ""
			h.log("hub", "rollout.released", id.Name, map[string]string{"version": desired.Version, "digest": desired.Digest})
		}
	}
	if err := h.save(); err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var out *Assignment
	if n.Released != nil {
		a := n.Released.Assignment
		out = &a
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignment": out})
}

// holdLocked records a hold or deny, auditing it when the reasons change.
func (h *Hub) holdLocked(n *Node, d Decision) {
	if !sameCodes(n.Hold, d.Hold) || !sameCodes(n.Deny, d.Deny) {
		h.log("hub", "rollout.held", n.ID, map[string]any{"version": n.Desired.Version, "hold": d.Hold, "deny": d.Deny})
	}
	if n.HeldSince == "" {
		n.HeldSince = h.now()
	}
	n.Hold, n.Deny = d.Hold, d.Deny
}

func sameCodes(a, b []Reason) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, r := range a {
		seen[r.Code+"\x00"+r.Msg]++
	}
	for _, r := range b {
		seen[r.Code+"\x00"+r.Msg]--
	}
	for _, v := range seen {
		if v != 0 {
			return false
		}
	}
	return true
}

// decide asks the policy about d for this node, given what it reports.
func (h *Hub) decide(ctx context.Context, node string, d *Desired, rep Reported) (Decision, error) {
	if h.cfg.Policy == nil {
		return Decision{}, nil
	}
	var current any
	if rep.Current != nil {
		current = map[string]string{"name": rep.Current.Name, "version": rep.Current.Version, "digest": rep.Current.Digest}
	}
	facts := rep.Facts
	if len(facts) == 0 {
		facts = json.RawMessage("null")
	}
	contracts := d.Contracts
	if contracts == nil {
		contracts = []string{}
	}
	return h.cfg.Policy.Decide(ctx, PolicyInput{
		Node: map[string]string{"id": node, "os": rep.OS, "arch": rep.Arch},
		Release: map[string]any{"name": d.Name, "version": d.Version, "digest": d.Digest, "commit": d.Commit,
			"dirty": d.Dirty, "build_record": d.BuildRecord, "contracts": contracts},
		Current: current, Facts: facts, Site: h.cfg.Site, Override: d.Override,
		Now: h.cfg.Now().UTC().Format(time.RFC3339),
	})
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

// SetRequest is the body of PUT /v1/nodes/{id}/desired. Override lifts the
// named holds for this release, if the policy lets them be lifted; the
// reason is required and goes to the audit log.
type SetRequest struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Override *struct {
		Reason string   `json:"reason"`
		Lift   []string `json:"lift"`
	} `json:"override,omitempty"`
}

// SetResponse says what was set and what, if anything, holds it back now.
type SetResponse struct {
	Desired *Desired `json:"desired"`
	Hold    []Reason `json:"hold"`
}

func (h *Hub) setDesired(w http.ResponseWriter, r *http.Request, id pki.Identity) {
	node := r.PathValue("id")
	if h.cfg.RequireS2Approval {
		h.log(id.String(), "desired.refused", node, map[string]string{"error": "changes go through S2 Approvals"})
		httpError(w, http.StatusForbidden, "this hub takes desired state only from requests approved in S2: file requestRollout there")
		return
	}
	var req SetRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	var ov *Override
	if req.Override != nil {
		if strings.TrimSpace(req.Override.Reason) == "" || len(req.Override.Lift) == 0 {
			httpError(w, http.StatusBadRequest, "an override needs a reason and the holds it lifts")
			return
		}
		ov = &Override{By: id.String(), Reason: req.Override.Reason, Lift: req.Override.Lift}
	}
	d, hold, err := h.SetDesired(r.Context(), id.String(), node, req.Name, req.Version, ov)
	if err != nil {
		code := http.StatusUnprocessableEntity
		var nf notFound
		if errors.As(err, &nf) {
			code = http.StatusNotFound
		}
		httpError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, SetResponse{Desired: d, Hold: hold})
}

type notFound struct{ error }

// Retryable is a refusal that is not a verdict on the release: it is not in
// the registry yet, or the registry or the policy engine could not be
// reached. A request from S2 refused this way is tried again.
type Retryable struct{ error }

func (r Retryable) Unwrap() error { return r.error }

// SetDesired verifies name@version and assigns it to node. The release is
// pulled and verified now, so a node is never pointed at something that does
// not verify, and the digest is pinned. The policy is asked at once: a deny
// refuses the change; a hold accepts it, and the hub releases it to the node
// when the hold clears. If the policy cannot be asked, nothing is set.
func (h *Hub) SetDesired(ctx context.Context, actor, node, name, version string, ov *Override) (*Desired, []Reason, error) {
	refuse := func(err error) (*Desired, []Reason, error) {
		h.log(actor, "desired.refused", node, map[string]string{"name": name, "version": version, "error": err.Error()})
		return nil, nil, err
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
		// Not there yet (an import still to come) or not reachable: a reason
		// to wait, not a verdict on the release.
		var netErr *url.Error
		if errors.Is(err, oci.ErrNotFound) || errors.As(err, &netErr) {
			return refuse(Retryable{err})
		}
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
		Commit:     m.Source.Commit, Dirty: *m.Source.Dirty, BuildRecord: m.BuildRecord,
		Override: ov, SetBy: actor, SetAt: h.now(),
	}
	if m.Requires != nil {
		d.Contracts = m.Requires.Contracts
	}
	dec := Decision{}
	if digestOf(rep) != digest {
		if dec, err = h.decide(ctx, node, d, rep); err != nil {
			return refuse(Retryable{fmt.Errorf("cannot check the rollout policy, so nothing is set: %w", err)})
		}
	}
	if len(dec.Deny) > 0 {
		msgs := make([]string, len(dec.Deny))
		for i, r := range dec.Deny {
			msgs[i] = r.Msg
		}
		return refuse(fmt.Errorf("the rollout policy denies it: %s", strings.Join(msgs, "; ")))
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	var from string
	if n.Desired != nil {
		from = n.Desired.Version
	}
	n.Desired = d
	n.Hold, n.Deny, n.HeldSince = nil, nil, ""
	detail := map[string]any{"from": from, "to": version, "digest": digest, "commit": m.Source.Commit}
	if ov != nil {
		detail["override"] = ov
	}
	h.log(actor, "desired.set", node, detail)
	if len(dec.Hold) > 0 {
		h.holdLocked(n, dec)
	}
	if err := h.save(); err != nil {
		return nil, nil, err
	}
	return d, dec.Hold, nil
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
		released := n.Released != nil && n.Desired != nil && n.Released.Digest == n.Desired.Digest
		switch {
		case n.Desired == nil:
			v.State = "unassigned"
		case rolledBack(rep, n.Desired.Digest) != "":
			v.State, v.Note = "rolled_back", rolledBack(rep, n.Desired.Digest)
		case contains(rep.Refused, n.Desired.Digest):
			v.State, v.Note = "refused", rep.LastError
		case digestOf(rep) == n.Desired.Digest && rep.Process.Healthy:
			v.State = "in_sync"
		case digestOf(rep) == n.Desired.Digest:
			v.State = "unhealthy"
		case !released && len(n.Deny) > 0:
			v.State, v.Note = "denied", reasons(n.Deny)
		case !released && len(n.Hold) > 0:
			v.State, v.Note = "held", reasons(n.Hold)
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

// rolledBack says why the node left digest, or "" if it did not.
func rolledBack(r Reported, digest string) string {
	for _, rb := range r.RolledBack {
		if rb.Digest == digest {
			to := rb.To
			if to == "" {
				to = "nothing"
			}
			return fmt.Sprintf("%s failed and the node went back to %s: %s", rb.Version, to, rb.Reason)
		}
	}
	return ""
}

func reasons(rs []Reason) string {
	msgs := make([]string, len(rs))
	for i, r := range rs {
		msgs[i] = r.Msg
	}
	return strings.Join(msgs, "; ")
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
