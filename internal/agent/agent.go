// Package agent is what runs on a node. It keeps the node on the release a
// registry tag names:
//
//  1. resolve the tag to a digest; if it is the one installed, keep running
//  2. otherwise pull it into staging, verify the signature, size and hash of
//     every file, and find the binary for this node's os/arch
//  3. move it into releases/, stop the old process, point current at the
//     new release, start it
//  4. report what runs, from what, and the last error, at /status and in
//     status.json
//
// Nothing that fails verification is ever moved out of staging. If the
// registry is unreachable the node keeps running what it has; on start the
// agent runs the installed release before it asks the registry anything, so a
// node works with no link at all.
//
// D1 scope: one tag set at start (the hub sets it from D2), no constraints
// (D3), and no automatic rollback (D4): a new release that exits is
// restarted with back-off and reported unhealthy.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/manifest"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
)

// Config is one node's agent configuration.
type Config struct {
	NodeID string
	Ref    oci.Ref // the desired release
	// DesiredFile, when set, holds the desired reference and is re-read on
	// every pass (until the hub sets it, at D2). A bad or missing file keeps
	// the last good reference.
	DesiredFile string
	// Hub, when set, is where the node checks in: it sends its status and
	// receives its assignment, a ref and the digest the hub verified. The last
	// assignment is kept on disk, so a node that loses the hub keeps going.
	Hub *HubClient
	// FactsURL is the gateway's GET /vehicles. When set, the node reports
	// what it says, and never stops the running release while it reports an
	// armed vehicle heard within FactsMaxAge (default 10 s).
	FactsURL    string
	FactsMaxAge time.Duration
	Key         []byte // release public key, PEM
	StateDir    string
	Args        []string // passed to the installed binary
	Interval    time.Duration
	Client      *oci.Client
	Log         *log.Logger
	// StopGrace is how long a stopped process gets between SIGTERM and SIGKILL.
	StopGrace time.Duration
	// HealthyAfter is the probation after a switch: the new release must stay
	// up this long and, if HealthURL is set, answer it with 200 at the end, or
	// the node rolls back to the release before it.
	HealthyAfter time.Duration
	HealthURL    string
	OS, Arch     string // default: this binary's
}

// Status is what the agent reports.
type Status struct {
	Node      string   `json:"node"`
	OS        string   `json:"os"`
	Arch      string   `json:"arch"`
	Desired   string   `json:"desired"`
	Pinned    string   `json:"pinned,omitempty"` // the digest the hub verified
	HubError  string   `json:"hub_error,omitempty"`
	LastHub   string   `json:"last_hub,omitempty"` // last successful check-in
	Current   *Release `json:"current"`
	Process   Process  `json:"process"`
	LastCheck string   `json:"last_check,omitempty"`
	LastError string   `json:"last_error,omitempty"`
	Refused   []string `json:"refused,omitempty"` // digests refused, most recent last
	Facts     *Facts   `json:"facts"`
	// Releases the node tried, found unhealthy and rolled back from.
	RolledBack []Rollback `json:"rolled_back,omitempty"`
	// Previous is what ran before Current, kept installed for a rollback.
	Previous *Release `json:"previous,omitempty"`
}

type Release struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Digest      string `json:"digest"`
	Commit      string `json:"commit"`
	Dirty       bool   `json:"dirty"`
	BuildRecord string `json:"build_record,omitempty"`
	Binary      string `json:"binary"`
	InstalledAt string `json:"installed_at"`
}

type Process struct {
	PID       int    `json:"pid,omitempty"`
	Running   bool   `json:"running"`
	Healthy   bool   `json:"healthy"`
	Restarts  int    `json:"restarts"`
	StartedAt string `json:"started_at,omitempty"`
	LastExit  string `json:"last_exit,omitempty"`
}

// Agent runs one node.
type Agent struct {
	cfg Config

	mu      sync.Mutex
	ref     oci.Ref
	pinned  string
	status  Status
	refused map[string]bool
	proc    *exec.Cmd
	exited  chan struct{}
	stopped bool // the agent stopped the process on purpose
}

func New(cfg Config) (*Agent, error) {
	if cfg.OS == "" {
		cfg.OS, cfg.Arch = runtime.GOOS, runtime.GOARCH
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.StopGrace <= 0 {
		cfg.StopGrace = 10 * time.Second
	}
	if cfg.FactsMaxAge <= 0 {
		cfg.FactsMaxAge = 10 * time.Second
	}
	if cfg.HealthyAfter <= 0 {
		cfg.HealthyAfter = 5 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = log.New(os.Stderr, "s1apo-agent ", log.LstdFlags|log.LUTC)
	}
	if cfg.Client == nil {
		cfg.Client = &oci.Client{}
	}
	for _, d := range []string{"releases", "staging"} {
		if err := os.MkdirAll(filepath.Join(cfg.StateDir, d), 0o755); err != nil {
			return nil, err
		}
	}
	a := &Agent{cfg: cfg, ref: cfg.Ref, refused: map[string]bool{}}
	a.status = Status{Node: cfg.NodeID, OS: cfg.OS, Arch: cfg.Arch}
	a.loadRefused()
	a.loadRollbacks()
	if cfg.Ref.Host != "" {
		a.status.Desired = cfg.Ref.String()
	}
	if cfg.Hub != nil {
		a.loadAssignment()
	}
	return a, nil
}

func (a *Agent) logf(format string, v ...any) { a.cfg.Log.Printf(format, v...) }

// Status returns a copy of the current status.
func (a *Agent) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.status
	if s.Current != nil {
		c := *s.Current
		s.Current = &c
	}
	s.Refused = append([]string(nil), s.Refused...)
	return s
}

func (a *Agent) update(f func(*Status)) {
	a.mu.Lock()
	f(&a.status)
	s := a.status
	a.mu.Unlock()
	b, _ := json.MarshalIndent(s, "", "  ")
	writeAtomic(filepath.Join(a.cfg.StateDir, "status.json"), append(b, '\n'))
}

// Run starts the installed release, if any, then reconciles every Interval
// until ctx ends, and finally stops the process.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.startInstalled(); err != nil {
		a.logf("installed release not started: %v", err)
		a.update(func(s *Status) { s.LastError = err.Error() })
	}
	t := time.NewTicker(a.cfg.Interval)
	defer t.Stop()
	for {
		a.Reconcile(ctx)
		select {
		case <-ctx.Done():
			a.stop()
			return nil
		case <-t.C:
		}
	}
}

// Reconcile makes one pass: resolve, and install if the digest changed.
func (a *Agent) Reconcile(ctx context.Context) {
	now := time.Now().UTC().Format(time.RFC3339)
	if facts := a.readFacts(ctx); facts != nil {
		a.update(func(s *Status) { s.Facts = facts })
	}
	if a.cfg.Hub != nil {
		a.checkIn(ctx)
	} else if a.cfg.DesiredFile != "" {
		if err := a.readDesired(); err != nil {
			a.logf("desired file: %v", err)
			a.update(func(s *Status) { s.LastCheck, s.LastError = now, err.Error() })
			return
		}
	}
	a.mu.Lock()
	ref, pinned := a.ref, a.pinned
	a.mu.Unlock()
	if ref.Host == "" {
		a.update(func(s *Status) { s.LastCheck, s.LastError = now, "no assignment yet" })
		return
	}
	digest, err := a.cfg.Client.Resolve(ctx, ref)
	if err == nil && digest == "" {
		err = fmt.Errorf("%s does not exist in the registry", ref)
	}
	if err == nil && pinned != "" && digest != pinned {
		err = fmt.Errorf("%s resolves to %s, but the hub verified %s: not installing", ref, short(digest), short(pinned))
	}
	if err != nil {
		a.logf("keeping what runs: %v", err)
		a.update(func(s *Status) { s.LastCheck, s.LastError = now, err.Error() })
		return
	}
	a.mu.Lock()
	cur := a.status.Current
	refused := a.refused[digest]
	a.mu.Unlock()
	if cur != nil && cur.Digest == digest {
		a.update(func(s *Status) { s.LastCheck, s.LastError = now, "" })
		return
	}
	if refused {
		a.update(func(s *Status) { s.LastCheck = now })
		return
	}
	if cur != nil {
		if armed := a.armedNow(ctx); len(armed) > 0 {
			msg := "held on the node: " + joinKeys(armed) + " armed; not stopping " + cur.Name + " " + cur.Version
			a.logf("%s", msg)
			a.update(func(s *Status) { s.LastCheck, s.LastError = now, msg })
			return
		}
	}
	rel, dir, err := a.fetch(ctx, ref, digest)
	if err != nil {
		a.logf("refused %s (%s): %v", ref, short(digest), err)
		a.refuse(digest)
		a.update(func(s *Status) { s.LastCheck, s.LastError = now, "refused "+short(digest)+": "+err.Error() })
		return
	}
	if err := a.switchTo(rel, dir); err != nil {
		a.logf("switch to %s failed: %v", rel.Version, err)
		a.update(func(s *Status) { s.LastCheck, s.LastError = now, err.Error() })
		return
	}
	a.update(func(s *Status) { s.LastCheck, s.LastError, s.Previous = now, "", cur })
	a.savePrevious(cur)
	if a.cfg.Hub != nil {
		a.checkIn(ctx) // say it is installing before the probation
	}
	if err := a.probation(ctx, rel); err != nil {
		a.rollback(rel, cur, err)
	} else {
		a.logf("%s %s passed probation", rel.Name, rel.Version)
		a.prune(rel, cur)
	}
	if a.cfg.Hub != nil {
		a.checkIn(ctx) // report the change now, not a pass later
	}
}

// fetch pulls the release into staging and verifies it; only then does it
// move into releases/.
func (a *Agent) fetch(ctx context.Context, ref oci.Ref, digest string) (*Release, string, error) {
	stage := filepath.Join(a.cfg.StateDir, "staging", randomName())
	defer os.RemoveAll(stage)
	got, err := a.cfg.Client.Pull(ctx, ref, stage)
	if err != nil {
		return nil, "", err
	}
	if got != digest {
		return nil, "", fmt.Errorf("the tag moved during the pull (%s, then %s)", short(digest), short(got))
	}
	m, err := bundle.Verify(stage, a.cfg.Key)
	if err != nil {
		return nil, "", err
	}
	art, err := a.pick(m)
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Join(a.cfg.StateDir, "releases", m.Name+"-"+m.Version+"-"+strings.TrimPrefix(digest, "sha256:")[:12])
	rel := &Release{
		Name: m.Name, Version: m.Version, Digest: digest, Commit: m.Source.Commit, Dirty: *m.Source.Dirty,
		BuildRecord: m.BuildRecord, Binary: art.Path, InstalledAt: time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := os.Stat(dir); err == nil {
		// Installed before (e.g. a rollback to it, or a restart mid-switch):
		// keep that verified copy.
		return rel, dir, nil
	}
	if err := os.Chmod(filepath.Join(stage, filepath.FromSlash(art.Path)), 0o755); err != nil {
		return nil, "", err
	}
	if err := os.Rename(stage, dir); err != nil {
		return nil, "", err
	}
	// The agent's note sits beside the bundle, so the installed directory stays
	// exactly the verified bundle.
	b, _ := json.MarshalIndent(rel, "", "  ")
	if err := os.WriteFile(dir+".json", append(b, '\n'), 0o644); err != nil {
		return nil, "", err
	}
	return rel, dir, nil
}

func (a *Agent) readDesired() error {
	b, err := os.ReadFile(a.cfg.DesiredFile)
	if err != nil {
		return err
	}
	ref, err := oci.ParseRef(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.ref = ref
	a.mu.Unlock()
	a.update(func(s *Status) { s.Desired = ref.String() })
	return nil
}

// pick finds the one binary for this node's os/arch.
func (a *Agent) pick(m *manifest.Manifest) (*manifest.Artifact, error) {
	var found []manifest.Artifact
	for _, x := range m.Artifacts {
		if x.Kind == "binary" && x.OS == a.cfg.OS && x.Arch == a.cfg.Arch {
			found = append(found, x)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no binary for %s/%s in %s %s", a.cfg.OS, a.cfg.Arch, m.Name, m.Version)
	case 1:
		return &found[0], nil
	}
	return nil, fmt.Errorf("%d binaries for %s/%s; D1 runs one per release", len(found), a.cfg.OS, a.cfg.Arch)
}

func (a *Agent) switchTo(rel *Release, dir string) error {
	a.mu.Lock()
	prev := a.status.Current
	a.mu.Unlock()
	from := "nothing"
	if prev != nil {
		from = prev.Version
	}
	a.logf("installing %s %s (%s) over %s", rel.Name, rel.Version, short(rel.Digest), from)
	a.stop()
	link := filepath.Join(a.cfg.StateDir, "current")
	tmp := link + ".new"
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join("releases", filepath.Base(dir)), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		return err
	}
	a.update(func(s *Status) { s.Current = rel; s.Process = Process{} })
	return a.start(rel)
}

// startInstalled runs whatever current points at, without the registry.
func (a *Agent) startInstalled() error {
	link := filepath.Join(a.cfg.StateDir, "current")
	target, err := os.Readlink(link)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dir := filepath.Join(a.cfg.StateDir, target)
	b, err := os.ReadFile(dir + ".json")
	if err != nil {
		return err
	}
	var rel Release
	if err := json.Unmarshal(b, &rel); err != nil {
		return err
	}
	// Re-verify before running: the disk is not trusted more than the registry.
	if _, err := bundle.Verify(dir, a.cfg.Key); err != nil {
		return fmt.Errorf("installed %s no longer verifies: %w", rel.Version, err)
	}
	a.logf("starting installed %s %s (%s) before contacting the registry", rel.Name, rel.Version, short(rel.Digest))
	prev := a.loadPrevious()
	a.update(func(s *Status) { s.Current, s.Previous = &rel, prev })
	return a.start(&rel)
}

func (a *Agent) start(rel *Release) error {
	bin := filepath.Join(a.cfg.StateDir, "current", filepath.FromSlash(rel.Binary))
	cmd := exec.Command(bin, a.cfg.Args...)
	cmd.Stdout, cmd.Stderr = prefixed(rel.Name+" | ", os.Stdout), prefixed(rel.Name+" | ", os.Stderr)
	if err := cmd.Start(); err != nil {
		a.update(func(s *Status) { s.Process.Running, s.Process.LastExit = false, err.Error() })
		return err
	}
	exited := make(chan struct{})
	a.mu.Lock()
	a.proc, a.exited, a.stopped = cmd, exited, false
	a.mu.Unlock()
	started := time.Now()
	a.update(func(s *Status) {
		s.Process.PID, s.Process.Running, s.Process.Healthy = cmd.Process.Pid, true, false
		s.Process.StartedAt = started.UTC().Format(time.RFC3339)
	})
	healthy := time.AfterFunc(a.cfg.HealthyAfter, func() {
		a.mu.Lock()
		same := a.proc == cmd
		a.mu.Unlock()
		if same && a.probe(context.Background()) == nil {
			a.update(func(s *Status) { s.Process.Healthy = true })
		}
	})
	go func() {
		err := cmd.Wait()
		healthy.Stop()
		close(exited)
		a.mu.Lock()
		mine, stopped := a.proc == cmd, a.stopped
		if mine {
			a.proc = nil
		}
		a.mu.Unlock()
		if !mine {
			return
		}
		exit := "exited"
		if err != nil {
			exit = err.Error()
		}
		a.update(func(s *Status) { s.Process.Running, s.Process.Healthy, s.Process.LastExit = false, false, exit })
		if stopped {
			return
		}
		// Not stopped by us: restart with back-off, unless a switch intervenes.
		up := time.Since(started)
		wait := 2 * time.Second
		if up < a.cfg.HealthyAfter {
			a.mu.Lock()
			n := a.status.Process.Restarts
			a.mu.Unlock()
			wait = min(time.Duration(1<<min(n, 4))*2*time.Second, 30*time.Second)
		}
		a.logf("%s %s %s after %s; restarting in %s", rel.Name, rel.Version, exit, up.Round(time.Millisecond), wait)
		time.Sleep(wait)
		a.mu.Lock()
		still := a.proc == nil && !a.stopped && a.status.Current != nil && a.status.Current.Digest == rel.Digest
		a.mu.Unlock()
		if still {
			a.update(func(s *Status) { s.Process.Restarts++ })
			a.start(rel)
		}
	}()
	return nil
}

// Stop ends the running process, as Run does when its context ends.
func (a *Agent) Stop() { a.stop() }

// stop ends the running process: SIGTERM, then SIGKILL after StopGrace.
func (a *Agent) stop() {
	a.mu.Lock()
	cmd, exited := a.proc, a.exited
	a.stopped = true
	a.mu.Unlock()
	if cmd == nil {
		return
	}
	cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(a.cfg.StopGrace):
		cmd.Process.Kill()
		<-exited
	}
}

// Handler serves GET /status and GET /healthz.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(a.Status())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	return mux
}

func short(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		d = d[:12]
	}
	return d
}

func randomName() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func writeAtomic(p string, b []byte) {
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, p)
	}
}

type prefixWriter struct {
	mu     sync.Mutex
	prefix string
	w      io.Writer
	buf    []byte
}

func prefixed(prefix string, w io.Writer) io.Writer { return &prefixWriter{prefix: prefix, w: w} }

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf = append(p.buf, b...)
	for {
		i := strings.IndexByte(string(p.buf), '\n')
		if i < 0 {
			break
		}
		fmt.Fprintf(p.w, "%s%s\n", p.prefix, p.buf[:i])
		p.buf = p.buf[i+1:]
	}
	return len(b), nil
}
