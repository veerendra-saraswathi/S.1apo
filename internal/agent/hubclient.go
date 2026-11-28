package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/hub"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
)

// HubClient reaches the hub over mutual TLS.
type HubClient struct {
	URL  string // e.g. https://hub:7443
	HTTP *http.Client
}

// CheckIn sends the status and returns the node's assignment, or nil.
func (c *HubClient) CheckIn(ctx context.Context, s Status) (*hub.Assignment, error) {
	body, _ := json.Marshal(s)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/v1/checkin", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hub: %s %s", resp.Status, bytes.TrimSpace(b))
	}
	var out struct {
		Assignment *hub.Assignment `json:"assignment"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("hub: %w", err)
	}
	return out.Assignment, nil
}

func (a *Agent) assignmentPath() string { return filepath.Join(a.cfg.StateDir, "assignment.json") }

// checkIn reports to the hub and takes its assignment. If the hub cannot be
// reached the last assignment stands.
func (a *Agent) checkIn(ctx context.Context) {
	as, err := a.cfg.Hub.CheckIn(ctx, a.Status())
	if err != nil {
		a.logf("hub unreachable, keeping the last assignment: %v", err)
		a.update(func(s *Status) { s.HubError = err.Error() })
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if as == nil {
		a.update(func(s *Status) { s.HubError, s.LastHub = "", now })
		return
	}
	if err := a.take(as); err != nil {
		a.update(func(s *Status) { s.HubError = "bad assignment: " + err.Error() })
		return
	}
	b, _ := json.MarshalIndent(as, "", "  ")
	writeAtomic(a.assignmentPath(), append(b, '\n'))
	a.update(func(s *Status) { s.HubError, s.LastHub = "", now })
}

func (a *Agent) take(as *hub.Assignment) error {
	ref, err := oci.ParseRef(as.Ref)
	if err != nil {
		return err
	}
	if len(as.Digest) != len("sha256:")+64 {
		return errors.New("assignment has no digest")
	}
	a.mu.Lock()
	a.ref, a.pinned = ref, as.Digest
	a.mu.Unlock()
	a.update(func(s *Status) { s.Desired, s.Pinned = ref.String(), as.Digest })
	return nil
}

func (a *Agent) loadAssignment() {
	b, err := os.ReadFile(a.assignmentPath())
	if err != nil {
		return
	}
	var as hub.Assignment
	if json.Unmarshal(b, &as) == nil {
		if err := a.take(&as); err == nil {
			a.logf("last assignment: %s (%s)", as.Ref, short(as.Digest))
		}
	}
}
