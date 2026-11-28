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
	"github.com/veerendra-saraswathi/S.1apo/internal/s2"
	"github.com/veerendra-saraswathi/S.1apo/internal/s2/s2test"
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
	return newFleetCfg(t, func(c *hub.Config) { c.Policy = policy })
}

func newFleetCfg(t *testing.T, change func(*hub.Config)) *fleet {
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
	cfg := hub.Config{StateDir: f.state, Registry: f.reg.Host(), Client: f.c, Key: f.key.Pub,
		StaleAfter: time.Minute, Log: log.New(io.Discard, "", 0), Now: func() time.Time { return f.clock },
		Site: hub.Site{Environment: "development", Contracts: []string{"telemetry/v1"}}}
	change(&cfg)
	h, err := hub.New(cfg)
	must(t, err)
	t.Cleanup(func() { h.Close() })
	f.hub = h
	tlsCfg, err := pki.ServerTLS(f.file("hub.pem"), f.file("hub.key"), f.file("ca.pem"))
	must(t, err)
	f.srv = httptest.NewUnstartedServer(h.Handler())
	f.srv.TLS = tlsCfg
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

// The hub joined to S2: changes come only from requests approved there, the
// hub reports what it sees, and its audit head lands in S2.
func TestS2Join(t *testing.T) {
	fake := s2test.New()
	t.Cleanup(fake.Close)
	f := newFleetCfg(t, func(c *hub.Config) {
		c.S2 = &hub.S2{Client: &s2.Client{BaseURL: fake.URL, TokenURL: fake.URL + "/token", ClientID: "s1apo-hub", Secret: "x"},
			HubID: "hub-test", Interval: time.Second}
		c.RequireS2Approval = true
	})
	f.release("0.1.0", f.key, runtime.GOARCH)
	f.release("0.3.0", bundletest.NewSigner(t), runtime.GOARCH)
	n := f.node("node-1")
	n.a.Reconcile(ctx)
	must(t, f.hub.SyncS2(ctx))
	if o := fake.Object("DeliveryNode", "node-1"); o == nil || o["state"] != "UNASSIGNED" {
		t.Fatalf("node not enrolled: %v", o)
	}

	// The operator certificate no longer sets desired state.
	if code, body := f.set("alice", "node-1", "0.1.0"); code != 403 || !strings.Contains(body, "approved in S2") {
		t.Fatalf("direct set with S2 approval required: %d %s", code, body)
	}

	// Approved in S2: the hub takes it, delivers it, and reports it back.
	fake.Approve("node-1", "daemon@0.1.0", "alice-sub", "bob-sub")
	must(t, f.hub.SyncS2(ctx))
	if v := view(f, "node-1"); v.Desired == nil || v.Desired.Version != "0.1.0" || !strings.Contains(v.Desired.SetBy, "approved by bob-sub") {
		t.Fatalf("approved request not taken: %+v", v.Desired)
	}
	if fake.Object("DeliveryRelease", "daemon@0.1.0") == nil {
		t.Fatal("release not registered")
	}
	n.a.Reconcile(ctx)
	n.running(t, "0.1.0")
	n.a.Reconcile(ctx)
	must(t, f.hub.SyncS2(ctx))
	if o := fake.Object("DeliveryNode", "node-1"); o["state"] != "IN_SYNC" || o["running"] != "daemon@0.1.0" {
		t.Fatalf("state not reported: %v", o)
	}

	// Nothing new: no request taken twice, no report repeated.
	reports, enrols := fake.Count("reportNodeState"), fake.Count("enrolNode")
	must(t, f.hub.SyncS2(ctx))
	if fake.Count("reportNodeState") != reports || fake.Count("enrolNode") != enrols {
		t.Fatal("an unchanged node was reported again")
	}
	if c := view(f, "node-1"); c.Desired.Version != "0.1.0" {
		t.Fatal("a request was taken twice")
	}

	// Approved in S2 but forged: the hub still refuses, and says so in S2.
	fake.Approve("node-1", "daemon@0.3.0", "alice-sub", "bob-sub")
	must(t, f.hub.SyncS2(ctx))
	note, _ := fake.Object("DeliveryNode", "node-1")["stateNote"].(string)
	if !strings.Contains(note, "refused by the hub") || !strings.Contains(note, "another key") {
		t.Fatalf("refusal not reported: %q", note)
	}
	if v := view(f, "node-1"); v.Desired.Version != "0.1.0" {
		t.Fatalf("a forged release was set: %+v", v.Desired)
	}

	// Two approvals before the hub looks: only the newer is delivered.
	f.release("0.2.0", f.key, runtime.GOARCH)
	f.release("0.2.1", f.key, runtime.GOARCH)
	sets := 0
	fake.Approve("node-1", "daemon@0.2.0", "alice-sub", "bob-sub")
	fake.Approve("node-1", "daemon@0.2.1", "alice-sub", "bob-sub")
	before, _ := audit.Read(filepath.Join(f.state, "audit.jsonl"))
	must(t, f.hub.SyncS2(ctx))
	after, _ := audit.Read(filepath.Join(f.state, "audit.jsonl"))
	for _, e := range after[len(before):] {
		if e.Action == "desired.set" {
			sets++
		}
	}
	if v := view(f, "node-1"); v.Desired.Version != "0.2.1" || sets != 1 {
		t.Fatalf("superseded request delivered: desired %s, %d sets", v.Desired.Version, sets)
	}

	// The hub's audit head is in S2.
	anchor := fake.Object("HubAuditAnchor", "hub-test")
	entries, err := audit.Read(filepath.Join(f.state, "audit.jsonl"))
	must(t, err)
	if anchor == nil || int(anchor["seq"].(float64)) < len(entries)-1 || anchor["head"] == "" {
		t.Fatalf("audit not anchored: %v (hub has %d entries)", anchor, len(entries))
	}

	// S2 unreachable: the sync fails, the node keeps running.
	fake.SetDown(true)
	if err := f.hub.SyncS2(ctx); err == nil {
		t.Fatal("a sync against a down S2 succeeded")
	}
	n.a.Reconcile(ctx)
	if s := n.a.Status(); !s.Process.Running || s.Current.Version != "0.2.1" {
		t.Fatalf("node affected by S2 being down: %+v", s)
	}
}

func s2Fleet(t *testing.T, fake *s2test.S2) *fleet {
	return newFleetCfg(t, func(c *hub.Config) {
		c.S2 = &hub.S2{Client: &s2.Client{BaseURL: fake.URL, TokenURL: fake.URL + "/token", ClientID: "s1apo-hub", Secret: "x"},
			HubID: "hub-test", Interval: time.Second}
		c.RequireS2Approval = true
	})
}

// A hub with fresh state on an S2 that an earlier hub reported to: its reports
// land, rather than S2 replaying the earlier hub's executions under the same
// idempotency keys.
func TestS2FreshHubIsNotReplayed(t *testing.T) {
	fake := s2test.New()
	t.Cleanup(fake.Close)
	a := s2Fleet(t, fake)
	a.node("node-1").a.Reconcile(ctx)
	must(t, a.hub.SyncS2(ctx))
	fake.SetProperty("DeliveryNode", "node-1", "state", "IN_SYNC") // what later reports said

	b := s2Fleet(t, fake)
	b.node("node-1").a.Reconcile(ctx)
	must(t, b.hub.SyncS2(ctx))
	if st := fake.Object("DeliveryNode", "node-1")["state"]; st != "UNASSIGNED" {
		t.Fatalf("the new hub's report was replayed away: S2 says %v", st)
	}
}

// An approval that exists before its node first checks in with this hub (S2
// knows the node from an earlier hub) is kept, and delivered when the node
// appears.
func TestS2RequestWaitsForItsNode(t *testing.T) {
	fake := s2test.New()
	t.Cleanup(fake.Close)
	f := s2Fleet(t, fake)
	f.release("0.1.0", f.key, runtime.GOARCH)
	fake.Put("DeliveryNode", "node-1", map[string]any{"nodeId": "node-1", "state": "IN_SYNC"})
	fake.Approve("node-1", "daemon@0.1.0", "alice-sub", "bob-sub")
	must(t, f.hub.SyncS2(ctx)) // the node has not checked in with this hub yet
	n := f.node("node-1")
	n.a.Reconcile(ctx)
	must(t, f.hub.SyncS2(ctx))
	if v := view(f, "node-1"); v.Desired == nil || v.Desired.Version != "0.1.0" {
		t.Fatalf("an early approval was lost: %+v; S2 note %v", v.Desired, fake.Object("DeliveryNode", "node-1"))
	}
	n.a.Reconcile(ctx)
	n.running(t, "0.1.0")
}

// An approved request for a release not yet in the registry waits for it,
// rather than being used up.
func TestS2RequestWaitsForItsRelease(t *testing.T) {
	fake := s2test.New()
	t.Cleanup(fake.Close)
	f := s2Fleet(t, fake)
	n := f.node("node-1")
	n.a.Reconcile(ctx)
	must(t, f.hub.SyncS2(ctx))
	fake.Approve("node-1", "daemon@0.1.0", "alice-sub", "bob-sub")
	must(t, f.hub.SyncS2(ctx))
	if note, _ := fake.Object("DeliveryNode", "node-1")["stateNote"].(string); !strings.Contains(note, "is waiting") {
		t.Fatalf("no waiting note: %q", note)
	}
	f.release("0.1.0", f.key, runtime.GOARCH) // the import arrives
	must(t, f.hub.SyncS2(ctx))
	if v := view(f, "node-1"); v.Desired == nil || v.Desired.Version != "0.1.0" {
		t.Fatalf("the request was used up while its release was missing: %+v", v.Desired)
	}
}
