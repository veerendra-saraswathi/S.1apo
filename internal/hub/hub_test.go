package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/agent"
	"github.com/veerendra-saraswathi/S.1apo/internal/audit"
	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/bundle/bundletest"
	"github.com/veerendra-saraswathi/S.1apo/internal/hub"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci/ocitest"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
)

var ctx = context.Background()

type fleet struct {
	t     *testing.T
	pki   string
	reg   *ocitest.Registry
	c     *oci.Client
	key   bundletest.Signer
	hub   *hub.Hub
	srv   *httptest.Server
	clock time.Time
	state string
}

func newFleet(t *testing.T) *fleet { return newFleetWith(t, nil) }

func newFleetWith(t *testing.T, policy hub.Policy) *fleet {
	f := &fleet{t: t, pki: t.TempDir(), reg: ocitest.New(), c: &oci.Client{PlainHTTP: true},
		key: bundletest.NewSigner(t), clock: time.Now()}
	t.Cleanup(f.reg.Close)
	must(t, pki.Init(f.pki))
	must(t, pki.Issue(f.pki, pki.KindServer, "hub"))
	for _, n := range []string{"node-1", "node-2"} {
		must(t, pki.Issue(f.pki, pki.KindNode, n))
	}
	must(t, pki.Issue(f.pki, pki.KindOperator, "alice"))
	f.state = t.TempDir()
	h, err := hub.New(hub.Config{StateDir: f.state, Registry: f.reg.Host(), Client: f.c, Key: f.key.Pub,
		StaleAfter: time.Minute, Log: log.New(io.Discard, "", 0), Now: func() time.Time { return f.clock },
		Policy: policy, Site: hub.Site{Environment: "development", Contracts: []string{"telemetry/v1"}}})
	must(t, err)
	t.Cleanup(func() { h.Close() })
	f.hub = h
	cfg, err := pki.ServerTLS(f.file("hub.pem"), f.file("hub.key"), f.file("ca.pem"))
	must(t, err)
	f.srv = httptest.NewUnstartedServer(h.Handler())
	f.srv.TLS = cfg
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fleet) file(name string) string { return filepath.Join(f.pki, name) }

func (f *fleet) url() string {
	return strings.Replace(f.srv.URL, "127.0.0.1", "localhost", 1)
}

// client is an HTTP client presenting name's certificate.
func (f *fleet) client(name string) *http.Client {
	cfg, err := pki.ClientTLS(f.file(name+".pem"), f.file(name+".key"), f.file("ca.pem"))
	must(f.t, err)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func (f *fleet) release(version string, s bundletest.Signer, goarch string) {
	f.t.Helper()
	bin := bundletest.BuildGo(f.t, filepath.Join("..", "agent", "testdata", "daemon"), runtime.GOOS, goarch, "-X main.version="+version)
	dir := bundletest.Make(f.t, s, "daemon", version, bin)
	m, err := bundle.Verify(dir, s.Pub)
	must(f.t, err)
	_, err = f.c.Push(ctx, oci.Ref{Host: f.reg.Host(), Repo: "s1apo/daemon", Tag: version}, dir, m)
	must(f.t, err)
}

type node struct {
	a      *agent.Agent
	marker string
}

func (f *fleet) node(name string) *node {
	f.t.Helper()
	dir := f.t.TempDir()
	return f.nodeAt(name, filepath.Join(dir, "state"), filepath.Join(dir, "running"))
}

func (f *fleet) nodeAt(name, state, marker string) *node {
	return f.nodeWith(name, state, marker, "")
}

func (f *fleet) nodeWith(name, state, marker, factsURL string) *node {
	a, err := agent.New(agent.Config{FactsURL: factsURL,
		NodeID: name, Key: f.key.Pub, StateDir: state, Args: []string{marker}, Client: f.c,
		Hub: &agent.HubClient{URL: f.url(), HTTP: f.client(name)}, Log: log.New(io.Discard, "", 0),
		StopGrace: 2 * time.Second, HealthyAfter: 200 * time.Millisecond,
	})
	must(f.t, err)
	f.t.Cleanup(a.Stop)
	return &node{a, marker}
}

func (n *node) running(t *testing.T, version string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, _ := os.ReadFile(n.marker); string(b) == version && n.a.Status().Process.Healthy {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(n.marker)
	t.Fatalf("%s never ran healthy; marker %q, status %+v", version, b, n.a.Status())
}

func (f *fleet) set(as, node, version string) (int, string) {
	body, _ := json.Marshal(hub.SetRequest{Name: "daemon", Version: version})
	req, _ := http.NewRequest(http.MethodPut, f.url()+"/v1/nodes/"+node+"/desired", bytes.NewReader(body))
	resp, err := f.client(as).Do(req)
	must(f.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (f *fleet) states() map[string]string {
	out := map[string]string{}
	for _, v := range f.hub.Nodes() {
		out[v.ID] = v.State
	}
	return out
}

func TestFleet(t *testing.T) {
	f := newFleet(t)
	f.release("0.1.0", f.key, runtime.GOARCH)
	f.release("0.2.0", f.key, runtime.GOARCH)
	f.release("0.3.0", bundletest.NewSigner(t), runtime.GOARCH)
	other := map[string]string{"amd64": "arm64", "arm64": "amd64"}[runtime.GOARCH]
	f.release("0.4.0", f.key, other)

	n1, n2 := f.node("node-1"), f.node("node-2")
	n1.a.Reconcile(ctx)
	n2.a.Reconcile(ctx)
	if s := f.states(); s["node-1"] != "unassigned" || s["node-2"] != "unassigned" {
		t.Fatalf("after enrolment: %v", s)
	}

	// Assign both to 0.1.0, then node-1 alone to 0.2.0.
	for _, n := range []string{"node-1", "node-2"} {
		if code, body := f.set("alice", n, "0.1.0"); code != 200 {
			t.Fatalf("set %s: %d %s", n, code, body)
		}
	}
	n1.a.Reconcile(ctx)
	n2.a.Reconcile(ctx)
	n1.running(t, "0.1.0")
	n2.running(t, "0.1.0")
	n1.a.Reconcile(ctx)
	n2.a.Reconcile(ctx)
	if s := f.states(); s["node-1"] != "in_sync" || s["node-2"] != "in_sync" {
		t.Fatalf("after 0.1.0: %v", s)
	}
	f.set("alice", "node-1", "0.2.0")
	n1.a.Reconcile(ctx)
	n1.running(t, "0.2.0")
	n1.a.Reconcile(ctx)
	if s := f.states(); s["node-1"] != "in_sync" || s["node-2"] != "in_sync" {
		t.Fatalf("after node-1 to 0.2.0: %v", s)
	}
	if b, _ := os.ReadFile(n2.marker); string(b) != "0.1.0" {
		t.Fatalf("node-2 moved too: %q", b)
	}

	// The hub refuses to assign what does not verify, or cannot run there.
	if code, body := f.set("alice", "node-2", "0.3.0"); code != 422 || !strings.Contains(body, "another key") {
		t.Fatalf("forged release assigned: %d %s", code, body)
	}
	if code, body := f.set("alice", "node-2", "0.4.0"); code != 422 || !strings.Contains(body, "no binary for node-2") {
		t.Fatalf("wrong-arch release assigned: %d %s", code, body)
	}
	if code, _ := f.set("alice", "node-9", "0.1.0"); code != 404 {
		t.Fatalf("unknown node: %d", code)
	}

	// Who may do what.
	if code, _ := f.set("node-1", "node-2", "0.2.0"); code != 403 {
		t.Fatalf("a node set desired state: %d", code)
	}
	spoof, _ := json.Marshal(map[string]any{"node": "node-2", "current": nil})
	resp, err := f.client("node-1").Post(f.url()+"/v1/checkin", "application/json", bytes.NewReader(spoof))
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("node-1 reported as node-2: %d", resp.StatusCode)
	}
	resp, err = f.client("alice").Post(f.url()+"/v1/checkin", "application/json", bytes.NewReader(spoof))
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("an operator checked in as a node: %d", resp.StatusCode)
	}

	// Someone with registry write access swaps what 0.2.0 holds after the hub
	// verified it: node-2, newly assigned 0.2.0, refuses, and keeps 0.1.0.
	f.set("alice", "node-2", "0.2.0")
	r, _ := http.Get(f.reg.URL + "/v2/s1apo/daemon/manifests/0.1.0")
	swapped, _ := io.ReadAll(r.Body)
	r.Body.Close()
	f.reg.SetManifest("s1apo/daemon", "0.2.0", swapped)
	n2.a.Reconcile(ctx)
	if s := n2.a.Status(); !strings.Contains(s.LastError, "the hub verified") || s.Current.Version != "0.1.0" {
		t.Fatalf("swapped tag: %+v", s)
	}

	// The hub goes away: nodes keep running; a restarted node keeps its
	// assignment from disk.
	f.srv.Close()
	n1.a.Reconcile(ctx)
	if s := n1.a.Status(); s.HubError == "" || s.Current.Version != "0.2.0" || !s.Process.Running {
		t.Fatalf("hub down: %+v", s)
	}

	// A node that stops checking in goes stale.
	f.clock = f.clock.Add(2 * time.Minute)
	if s := f.states(); s["node-1"] != "stale" {
		t.Fatalf("no check-in for 2 minutes: %v", s)
	}

	// The audit log tells the story, and its chain holds.
	entries, err := audit.Read(filepath.Join(f.state, "audit.jsonl"))
	must(t, err)
	count := map[string]int{}
	for _, e := range entries {
		count[e.Action]++
	}
	want := map[string]int{"node.enrolled": 2, "desired.set": 4, "desired.refused": 3, "node.release_changed": 3}
	for k, v := range want {
		if count[k] != v {
			t.Errorf("audit %s: %d, want %d (all: %v)", k, count[k], v, count)
		}
	}
}

// fakePolicy has the shape of policies/s1apo/rollout.rego, small enough to
// read: hold while a vehicle is armed and something runs, deny version 0.4.0,
// or fail like an unreachable engine. The Rego itself is tested by opa test.
type fakePolicy struct {
	mu       sync.Mutex
	down     bool
	allowAll bool
	inputs   []hub.PolicyInput
}

func (p *fakePolicy) set(f func(*fakePolicy)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

func (p *fakePolicy) last() hub.PolicyInput {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inputs[len(p.inputs)-1]
}

func (p *fakePolicy) Decide(ctx context.Context, in hub.PolicyInput) (hub.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inputs = append(p.inputs, in)
	if p.down {
		return hub.Decision{}, io.ErrUnexpectedEOF
	}
	if p.allowAll {
		return hub.Decision{}, nil
	}
	var d hub.Decision
	if in.Release["version"] == "0.4.0" {
		d.Deny = append(d.Deny, hub.Reason{Code: "contract_unsupported", Msg: "0.4.0 speaks telemetry/v9"})
	}
	var facts agent.Facts
	json.Unmarshal(in.Facts, &facts)
	for _, v := range facts.Vehicles {
		if v.Armed && in.Current != nil {
			d.Hold = append(d.Hold, hub.Reason{Code: "vehicle_armed", Msg: v.ObjectKey + " is armed"})
		}
	}
	return d, nil
}

// gateway serves GET /vehicles like S1.a's mavlink-gateway -status-addr.
type gateway struct {
	*httptest.Server
	armed atomic.Bool
}

func newGateway(t *testing.T) *gateway {
	g := &gateway{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"vehicles": []map[string]any{{
			"object_key": "DRN-0001", "armed": g.armed.Load(), "system_state": "ACTIVE",
			"last_heartbeat": time.Now().UTC().Format(time.RFC3339Nano)}}})
	}))
	t.Cleanup(g.Close)
	return g
}

func TestPolicyGatesRollout(t *testing.T) {
	p := &fakePolicy{}
	f := newFleetWith(t, p)
	for _, v := range []string{"0.1.0", "0.2.0", "0.3.0", "0.4.0"} {
		f.release(v, f.key, runtime.GOARCH)
	}
	gw := newGateway(t)
	dir := t.TempDir()
	n := f.nodeWith("node-1", filepath.Join(dir, "state"), filepath.Join(dir, "running"), gw.URL+"/vehicles")
	n.a.Reconcile(ctx)

	// First install: nothing runs yet, so an armed vehicle does not hold it.
	gw.armed.Store(true)
	if code, body := f.set("alice", "node-1", "0.1.0"); code != 200 {
		t.Fatalf("set 0.1.0: %d %s", code, body)
	}
	n.a.Reconcile(ctx)
	n.running(t, "0.1.0")

	// Armed: 0.2.0 is accepted but held, and the node keeps 0.1.0.
	code, body := f.set("alice", "node-1", "0.2.0")
	if code != 200 || !strings.Contains(body, "vehicle_armed") {
		t.Fatalf("set while armed: %d %s", code, body)
	}
	n.a.Reconcile(ctx)
	n.a.Reconcile(ctx)
	if v := view(f, "node-1"); v.State != "held" || !strings.Contains(v.Note, "DRN-0001 is armed") {
		t.Fatalf("while armed: %+v", v)
	}
	if b, _ := os.ReadFile(n.marker); string(b) != "0.1.0" {
		t.Fatalf("the node moved while armed: %q", b)
	}
	last := p.last()
	if last.Current == nil || !strings.Contains(string(last.Facts), "DRN-0001") || last.Site.Contracts[0] != "telemetry/v1" {
		t.Fatalf("the policy was not told what it needs: %+v", last)
	}

	// Landed: the hold clears on the next check-in and the node upgrades.
	gw.armed.Store(false)
	n.a.Reconcile(ctx)
	n.running(t, "0.2.0")
	n.a.Reconcile(ctx)
	if v := view(f, "node-1"); v.State != "in_sync" {
		t.Fatalf("after landing: %+v", v)
	}

	// A deny refuses the change outright, and nothing is set.
	if code, body := f.set("alice", "node-1", "0.4.0"); code != 422 || !strings.Contains(body, "denies it") {
		t.Fatalf("denied release: %d %s", code, body)
	}
	if v := view(f, "node-1"); v.Desired.Version != "0.2.0" {
		t.Fatalf("a denied release was set: %+v", v.Desired)
	}

	// The engine is down: nothing is set (fail closed).
	p.set(func(p *fakePolicy) { p.down = true })
	if code, body := f.set("alice", "node-1", "0.3.0"); code != 422 || !strings.Contains(body, "cannot check the rollout policy") {
		t.Fatalf("policy down: %d %s", code, body)
	}
	p.set(func(p *fakePolicy) { p.down = false })

	// The hub releases 0.3.0 (its policy saw no armed vehicle), but the drone
	// arms before the node acts: the node's own interlock keeps 0.2.0.
	p.set(func(p *fakePolicy) { p.allowAll = true })
	f.set("alice", "node-1", "0.3.0")
	gw.armed.Store(true)
	n.a.Reconcile(ctx)
	if s := n.a.Status(); !strings.Contains(s.LastError, "held on the node: DRN-0001 armed") || s.Current.Version != "0.2.0" {
		t.Fatalf("interlock: %+v", s)
	}
	gw.armed.Store(false)
	n.a.Reconcile(ctx)
	n.running(t, "0.3.0")

	entries, err := audit.Read(filepath.Join(f.state, "audit.jsonl"))
	must(t, err)
	count := map[string]int{}
	for _, e := range entries {
		count[e.Action]++
	}
	if count["rollout.held"] != 1 || count["rollout.released"] < 2 || count["desired.refused"] != 2 {
		t.Fatalf("audit: %v", count)
	}
}

func view(f *fleet, id string) hub.NodeView {
	for _, v := range f.hub.Nodes() {
		if v.ID == id {
			return v
		}
	}
	return hub.NodeView{}
}
