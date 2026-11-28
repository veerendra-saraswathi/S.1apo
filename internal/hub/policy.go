package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Reason is one rule's verdict, with a code the policy and the override
// share.
type Reason struct {
	Code string `json:"code"`
	Msg  string `json:"msg"`
}

// Decision is the policy's answer: deny means never, hold means not yet.
type Decision struct {
	Deny []Reason `json:"deny"`
	Hold []Reason `json:"hold"`
}

func (d Decision) Clear() bool { return len(d.Deny) == 0 && len(d.Hold) == 0 }

// Site is the hub's description of where it runs, passed to the policy.
type Site struct {
	Environment        string   `json:"environment"` // development or production
	Contracts          []string `json:"contracts"`   // what the site's systems serve, e.g. telemetry/v1
	RequireBuildRecord bool     `json:"require_build_record"`
	MaxFactAgeS        int      `json:"max_fact_age_s"`
	MaintenanceWindows []Window `json:"maintenance_windows"`
}

// Window is a weekly maintenance window, in UTC.
type Window struct {
	Days  []string `json:"days"` // Mon, Tue, ...
	Start string   `json:"start"`
	End   string   `json:"end"`
}

// Override lifts named holds, for one desired release, with a reason.
type Override struct {
	By     string   `json:"by"`
	Reason string   `json:"reason"`
	Lift   []string `json:"lift"`
}

// PolicyInput is what the policy decides on (policies/s1apo/rollout.rego).
type PolicyInput struct {
	Node     map[string]string `json:"node"`
	Release  map[string]any    `json:"release"`
	Current  any               `json:"current"`
	Facts    json.RawMessage   `json:"facts"`
	Site     Site              `json:"site"`
	Override *Override         `json:"override"`
	Now      string            `json:"now"`
}

// Policy decides whether a release may go to a node now.
type Policy interface {
	Decide(ctx context.Context, in PolicyInput) (Decision, error)
}

// OPA asks an OPA server for data.s1apo.rollout.decision.
type OPA struct {
	URL  string // e.g. http://opa:8181
	HTTP *http.Client
}

func (o *OPA) Decide(ctx context.Context, in PolicyInput) (Decision, error) {
	body, err := json.Marshal(map[string]any{"input": in})
	if err != nil {
		return Decision{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.URL+"/v1/data/s1apo/rollout/decision", bytes.NewReader(body))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	c := o.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("policy engine: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("policy engine: %s %s", resp.Status, bytes.TrimSpace(b))
	}
	var out struct {
		Result *Decision `json:"result"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return Decision{}, fmt.Errorf("policy engine: %w", err)
	}
	if out.Result == nil {
		// OPA answers 200 with no result when the policy is not loaded.
		return Decision{}, errors.New("policy engine: no decision (is s1apo.rollout loaded?)")
	}
	return *out.Result, nil
}
