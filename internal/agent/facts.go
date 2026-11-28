package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Facts is what the node's gateway last heard from its vehicles, read from
// the gateway's GET /vehicles (S1.a mavlink-gateway -status-addr).
type Facts struct {
	ReadAt   string    `json:"read_at"`
	Error    string    `json:"error"`
	Vehicles []Vehicle `json:"vehicles"`
}

type Vehicle struct {
	ObjectKey     string `json:"object_key"`
	Armed         bool   `json:"armed"`
	SystemState   string `json:"system_state"`
	LastHeartbeat string `json:"last_heartbeat"`
}

func (a *Agent) readFacts(ctx context.Context) *Facts {
	if a.cfg.FactsURL == "" {
		return nil
	}
	f := &Facts{ReadAt: time.Now().UTC().Format(time.RFC3339Nano), Vehicles: []Vehicle{}}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.FactsURL, nil)
	if err == nil {
		var resp *http.Response
		if resp, err = http.DefaultClient.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("%s", resp.Status)
			} else {
				var body struct {
					Vehicles []Vehicle `json:"vehicles"`
				}
				if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err == nil {
					f.Vehicles = body.Vehicles
				}
			}
		}
	}
	if err != nil {
		f.Error = err.Error()
	}
	return f
}

// armedNow lists vehicles the gateway heard armed within FactsMaxAge. It is
// the node's own interlock, checked just before the running release is
// stopped, whatever the hub decided: positive evidence of an armed vehicle
// always stops the change. Unknown state does not; that is the hub's call,
// which an operator can override with a reason.
func (a *Agent) armedNow(ctx context.Context) []string {
	f := a.readFacts(ctx)
	if f == nil || f.Error != "" {
		return nil
	}
	var out []string
	for _, v := range f.Vehicles {
		t, err := time.Parse(time.RFC3339Nano, v.LastHeartbeat)
		if v.Armed && err == nil && time.Since(t) <= a.cfg.FactsMaxAge {
			out = append(out, v.ObjectKey)
		}
	}
	return out
}

func joinKeys(keys []string) string { return strings.Join(keys, ", ") }
