package agent

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/bundle/bundletest"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci/ocitest"
)

var ctx = context.Background()

type rig struct {
	t       *testing.T
	reg     *ocitest.Registry
	c       *oci.Client
	key     bundletest.Signer
	state   string
	marker  string
	desired string
}

func newRig(t *testing.T) *rig {
	reg := ocitest.New()
	t.Cleanup(reg.Close)
	dir := t.TempDir()
	return &rig{t: t, reg: reg, c: &oci.Client{PlainHTTP: true}, key: bundletest.NewSigner(t),
		state: filepath.Join(dir, "state"), marker: filepath.Join(dir, "running"), desired: filepath.Join(dir, "desired")}
}

func (r *rig) ref(version string) oci.Ref {
	return oci.Ref{Host: r.reg.Host(), Repo: "s1apo/daemon", Tag: version}
}

// release builds the daemon at version for goos/goarch, bundles it, signs it
// with s and pushes it.
func (r *rig) release(version string, s bundletest.Signer, goos, goarch string) string {
	r.t.Helper()
	bin := bundletest.BuildGo(r.t, filepath.Join("testdata", "daemon"), goos, goarch, "-X main.version="+version)
	semver := version
	if !strings.Contains(version, ".") {
		semver = "0.0.1-" + version
	}
	dir := bundletest.Make(r.t, s, "daemon", semver, bin)
	m, err := bundle.Verify(dir, s.Pub)
	if err != nil {
		r.t.Fatal(err)
	}
	d, err := r.c.Push(ctx, r.ref(version), dir, m)
	if err != nil {
		r.t.Fatal(err)
	}
	return d
}

func (r *rig) agent() *Agent {
	r.t.Helper()
	a, err := New(Config{
		NodeID: "node-1", Ref: r.ref("0.1.0"), DesiredFile: r.desired, Key: r.key.Pub, StateDir: r.state,
		Args: []string{r.marker}, Client: r.c, Log: log.New(io.Discard, "", 0),
		StopGrace: 2 * time.Second, HealthyAfter: 300 * time.Millisecond,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(a.stop)
	return a
}

func (r *rig) want(version string) {
	r.t.Helper()
	r.setDesired(version)
}

func (r *rig) setDesired(version string) {
	if err := os.WriteFile(r.desired, []byte(r.ref(version).String()+"\n"), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// running waits until the daemon has written version to the marker file.
func (r *rig) running(version string) {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, _ := os.ReadFile(r.marker); string(b) == version {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(r.marker)
	r.t.Fatalf("daemon %q never ran; marker says %q", version, b)
}

func TestInstallUpgradeRefuseOffline(t *testing.T) {
	r := newRig(t)
	r.release("0.1.0", r.key, runtime.GOOS, runtime.GOARCH)
	d2 := r.release("0.2.0", r.key, runtime.GOOS, runtime.GOARCH)
	forged := r.release("0.3.0", bundletest.NewSigner(t), runtime.GOOS, runtime.GOARCH)

	a := r.agent()
	r.want("0.1.0")
	a.Reconcile(ctx)
	r.running("0.1.0")
	s := a.Status()
	if s.Current == nil || s.Current.Version != "0.1.0" || !s.Process.Running || s.LastError != "" {
		t.Fatalf("after install: %+v", s)
	}

	// Upgrade: the old process stops, the new one runs.
	r.want("0.2.0")
	a.Reconcile(ctx)
	r.running("0.2.0")
	if s := a.Status(); s.Current.Version != "0.2.0" || s.Current.Digest != d2 {
		t.Fatalf("after upgrade: %+v", s.Current)
	}

	// A release signed by another key is refused; 0.2.0 keeps running, and the
	// refused digest is not fetched again.
	r.want("0.3.0")
	a.Reconcile(ctx)
	s = a.Status()
	if s.Current.Version != "0.2.0" || !s.Process.Running || !strings.Contains(s.LastError, "another key") {
		t.Fatalf("forged release: %+v", s)
	}
	if len(s.Refused) != 1 || s.Refused[0] != forged {
		t.Fatalf("refused list: %v", s.Refused)
	}
	a.Reconcile(ctx)
	if n := len(a.Status().Refused); n != 1 {
		t.Fatalf("refused digest fetched again: %d entries", n)
	}
	if entries, _ := os.ReadDir(filepath.Join(r.state, "staging")); len(entries) != 0 {
		t.Fatalf("staging left behind: %v", entries)
	}

	// The registry goes away: 0.2.0 keeps running and the error is reported.
	r.want("0.2.0")
	r.reg.SetDown(true)
	a.Reconcile(ctx)
	if s := a.Status(); s.Current.Version != "0.2.0" || !s.Process.Running || !strings.Contains(s.LastError, "503") {
		t.Fatalf("registry down: %+v", s)
	}

	// The node restarts with no registry: it runs what it has.
	a.stop()
	os.Remove(r.marker)
	b := r.agent()
	if err := b.startInstalled(); err != nil {
		t.Fatal(err)
	}
	r.running("0.2.0")
	b.stop()

	// The installed binary is changed on disk: the node will not run it.
	link, _ := os.Readlink(filepath.Join(r.state, "current"))
	bin := filepath.Join(r.state, link, "files", "daemon-"+runtime.GOOS+"-"+runtime.GOARCH)
	f, _ := os.OpenFile(bin, os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte("x"))
	f.Close()
	c := r.agent()
	if err := c.startInstalled(); err == nil || !strings.Contains(err.Error(), "no longer verifies") {
		t.Fatalf("tampered install: %v", err)
	}
}

func TestNoBinaryForThisNode(t *testing.T) {
	r := newRig(t)
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	r.release("0.1.0", r.key, "linux", other)
	a := r.agent()
	a.cfg.OS, a.cfg.Arch = "linux", map[string]string{"arm64": "amd64", "amd64": "arm64"}[other]
	r.want("0.1.0")
	a.Reconcile(ctx)
	if s := a.Status(); s.Current != nil || !strings.Contains(s.LastError, "no binary for linux/") {
		t.Fatalf("%+v", s)
	}
}

func TestCrashingReleaseIsRestarted(t *testing.T) {
	r := newRig(t)
	r.release("crash", r.key, runtime.GOOS, runtime.GOARCH)
	a := r.agent()
	r.want("crash")
	a.Reconcile(ctx)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s := a.Status(); s.Process.Restarts >= 1 && !s.Process.Healthy {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("a crashing release was not restarted: %+v", a.Status().Process)
}

func TestBadDesiredFileKeepsLastRef(t *testing.T) {
	r := newRig(t)
	r.release("0.1.0", r.key, runtime.GOOS, runtime.GOARCH)
	a := r.agent()
	r.want("0.1.0")
	a.Reconcile(ctx)
	r.running("0.1.0")
	os.WriteFile(r.desired, []byte("not a reference"), 0o644)
	a.Reconcile(ctx)
	if s := a.Status(); s.Current.Version != "0.1.0" || !s.Process.Running || !strings.Contains(s.LastError, "reference") {
		t.Fatalf("%+v", s)
	}
}
