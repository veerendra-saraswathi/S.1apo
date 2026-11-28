package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
)

// Rollback records a release the node tried, found unhealthy and left.
type Rollback struct {
	Digest  string `json:"digest"`
	Version string `json:"version"`
	To      string `json:"to,omitempty"` // the version it went back to; empty if there was none
	Reason  string `json:"reason"`
	At      string `json:"at"`
}

func releaseDir(stateDir string, r *Release) string {
	return filepath.Join(stateDir, "releases", r.Name+"-"+r.Version+"-"+strings.TrimPrefix(r.Digest, "sha256:")[:12])
}

// probe asks the release's health endpoint once.
func (a *Agent) probe(ctx context.Context) error {
	if a.cfg.HealthURL == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.HealthURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check: %s", resp.Status)
	}
	return nil
}

// probation watches a release the node has just switched to, for
// HealthyAfter. It passes when the process stayed up the whole time and its
// health check answers at the end; it fails as soon as the process exits.
func (a *Agent) probation(ctx context.Context, rel *Release) error {
	a.mu.Lock()
	exited := a.exited
	a.mu.Unlock()
	if exited == nil {
		return errors.New("the process did not start")
	}
	deadline := time.Now().Add(a.cfg.HealthyAfter)
	tick := min(time.Second, a.cfg.HealthyAfter/4)
	var lastProbe error
	for {
		select {
		case <-exited:
			a.mu.Lock()
			exit := a.status.Process.LastExit
			a.mu.Unlock()
			return fmt.Errorf("exited during probation (%s)", exit)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(tick):
		}
		lastProbe = a.probe(ctx)
		if time.Now().After(deadline) {
			if lastProbe != nil {
				return fmt.Errorf("up for %s but unhealthy: %v", a.cfg.HealthyAfter, lastProbe)
			}
			a.update(func(s *Status) { s.Process.Healthy = true })
			return nil
		}
	}
}

// rollback leaves bad for prev, the release that ran before it, which is
// verified again from disk first. With no prev the bad release is stopped
// and the node reports that it has nothing to run.
func (a *Agent) rollback(bad, prev *Release, why error) {
	now := time.Now().UTC().Format(time.RFC3339)
	rb := Rollback{Digest: bad.Digest, Version: bad.Version, Reason: why.Error(), At: now}
	a.refuse(bad.Digest)
	defer a.recordRollback(&rb) // after rb.To is known
	if prev == nil {
		a.logf("%s %s failed: %v; nothing to roll back to", bad.Name, bad.Version, why)
		a.stop()
		a.update(func(s *Status) {
			s.LastError = fmt.Sprintf("%s %s failed: %v; nothing to roll back to", bad.Name, bad.Version, why)
		})
		return
	}
	rb.To = prev.Version
	dir := releaseDir(a.cfg.StateDir, prev)
	if _, err := bundle.Verify(dir, a.cfg.Key); err != nil {
		a.logf("cannot roll back to %s: %v", prev.Version, err)
		a.stop()
		a.update(func(s *Status) {
			s.LastError = fmt.Sprintf("%s failed (%v), and %s no longer verifies: %v", bad.Version, why, prev.Version, err)
		})
		return
	}
	a.logf("rolling back from %s to %s: %v", bad.Version, prev.Version, why)
	if err := a.switchTo(prev, dir); err != nil {
		a.update(func(s *Status) { s.LastError = "rollback failed: " + err.Error() })
		return
	}
	a.update(func(s *Status) {
		s.LastError = fmt.Sprintf("rolled back from %s to %s: %v", bad.Version, prev.Version, why)
		s.Previous = nil
	})
	a.savePrevious(nil)
	os.RemoveAll(releaseDir(a.cfg.StateDir, bad))
	os.Remove(releaseDir(a.cfg.StateDir, bad) + ".json")
}

// refuse remembers a digest the node will not install again, on disk, so a
// restarted node does not retry a release it already found bad or forged.
func (a *Agent) refuse(digest string) {
	a.mu.Lock()
	a.refused[digest] = true
	list := make([]string, 0, len(a.refused))
	for d := range a.refused {
		list = append(list, d)
	}
	a.mu.Unlock()
	b, _ := json.Marshal(list)
	writeAtomic(filepath.Join(a.cfg.StateDir, "refused.json"), b)
	a.update(func(s *Status) {
		for _, d := range s.Refused {
			if d == digest {
				return
			}
		}
		s.Refused = append(s.Refused, digest)
	})
}

func (a *Agent) loadRefused() {
	b, err := os.ReadFile(filepath.Join(a.cfg.StateDir, "refused.json"))
	if err != nil {
		return
	}
	var list []string
	if json.Unmarshal(b, &list) == nil {
		for _, d := range list {
			a.refused[d] = true
		}
		a.status.Refused = list
	}
}

// prune keeps the running release and the one before it, for a rollback,
// and removes the rest.
func (a *Agent) prune(cur, prev *Release) {
	keep := map[string]bool{}
	for _, r := range []*Release{cur, prev} {
		if r != nil {
			keep[filepath.Base(releaseDir(a.cfg.StateDir, r))] = true
		}
	}
	entries, _ := os.ReadDir(filepath.Join(a.cfg.StateDir, "releases"))
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".json")
		if !keep[name] {
			os.RemoveAll(filepath.Join(a.cfg.StateDir, "releases", e.Name()))
		}
	}
}

// The release before the current one survives a node restart, so a node
// can still roll back after one.
func (a *Agent) savePrevious(r *Release) {
	p := filepath.Join(a.cfg.StateDir, "previous.json")
	if r == nil {
		os.Remove(p)
		return
	}
	b, _ := json.Marshal(r)
	writeAtomic(p, b)
}

func (a *Agent) loadPrevious() *Release {
	b, err := os.ReadFile(filepath.Join(a.cfg.StateDir, "previous.json"))
	if err != nil {
		return nil
	}
	var r Release
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	if _, err := os.Stat(releaseDir(a.cfg.StateDir, &r)); err != nil {
		return nil
	}
	return &r
}

// recordRollback keeps the record on disk beside refused.json, so a restarted
// node still says why it will not run a digest.
func (a *Agent) recordRollback(rb *Rollback) {
	a.update(func(s *Status) { s.RolledBack = append(s.RolledBack, *rb) })
	st := a.Status()
	b, _ := json.Marshal(st.RolledBack)
	writeAtomic(filepath.Join(a.cfg.StateDir, "rolled_back.json"), b)
}

func (a *Agent) loadRollbacks() {
	b, err := os.ReadFile(filepath.Join(a.cfg.StateDir, "rolled_back.json"))
	if err != nil {
		return
	}
	var list []Rollback
	if json.Unmarshal(b, &list) == nil {
		a.status.RolledBack = list
	}
}
