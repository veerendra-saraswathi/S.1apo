// Package s2test is a fake S2 for the hub's tests: a token endpoint, the
// fleet-delivery actions with create/modify semantics, executions, objects.
// It checks the bearer token and, like S2, replays a repeated Idempotency-Key.
package s2test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

const token = "fake-token"

var creates = map[string]string{"enrolNode": "DeliveryNode", "registerRelease": "DeliveryRelease", "openAuditAnchor": "HubAuditAnchor"}
var modifies = map[string]string{"reportNodeState": "DeliveryNode", "anchorAudit": "HubAuditAnchor", "requestRollout": "DeliveryNode"}
var keys = map[string]string{"DeliveryNode": "nodeId", "DeliveryRelease": "releaseId", "HubAuditAnchor": "hubId"}

type Execution struct {
	ID         string         `json:"id"`
	Action     string         `json:"action"`
	Status     string         `json:"status"`
	Parameters map[string]any `json:"parameters"`
	ActorID    string         `json:"actor_id"`
	ApprovedBy string         `json:"approved_by"`
	CreatedAt  string         `json:"created_at"`
}

type S2 struct {
	*httptest.Server
	mu         sync.Mutex
	Objects    map[string]map[string]map[string]any // type -> key -> properties
	Executions []Execution
	byKey      map[string]Execution
	Down       bool
}

func New() *S2 {
	f := &S2{Objects: map[string]map[string]map[string]any{}, byKey: map[string]Execution{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Approve records a requestRollout that a person asked for and another approved.
func (f *S2) Approve(node, release, requester, approver string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	params := map[string]any{"nodeId": node, "release": release, "reason": "test"}
	f.apply("requestRollout", params, requester)
	f.Executions[len(f.Executions)-1].ApprovedBy = approver
}

// SetDown makes the fake answer 503 to everything, or recover.
func (f *S2) SetDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Down = down
}

// Put creates an object, as an earlier hub would have.
func (f *S2) Put(t, key string, props map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Objects[t] == nil {
		f.Objects[t] = map[string]map[string]any{}
	}
	f.Objects[t][key] = props
}

// SetProperty changes an object directly, as later activity would.
func (f *S2) SetProperty(t, key, prop string, v any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Objects[t][key][prop] = v
}

// Count is how many executions of action ran.
func (f *S2) Count(action string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, e := range f.Executions {
		if e.Action == action {
			n++
		}
	}
	return n
}

func (f *S2) Object(t, key string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Objects[t][key]
}

func (f *S2) apply(action string, params map[string]any, actor string) (Execution, int) {
	ex := Execution{ID: fmt.Sprintf("00000000-0000-0000-0000-%012d", len(f.Executions)+1), Action: action,
		Status: "succeeded", Parameters: params, ActorID: actor,
		CreatedAt: time.Now().UTC().Add(time.Duration(len(f.Executions)) * time.Millisecond).Format(time.RFC3339Nano)}
	if t, ok := creates[action]; ok {
		k := params[keys[t]].(string)
		if f.Objects[t] == nil {
			f.Objects[t] = map[string]map[string]any{}
		}
		if _, exists := f.Objects[t][k]; exists {
			ex.Status = "failed"
			f.Executions = append(f.Executions, ex)
			return ex, 409
		}
		f.Objects[t][k] = map[string]any{}
		for p, v := range params {
			f.Objects[t][k][p] = v
		}
	} else if t, ok := modifies[action]; ok {
		k := params[keys[t]].(string)
		o, exists := f.Objects[t][k]
		if !exists {
			ex.Status = "failed"
			f.Executions = append(f.Executions, ex)
			return ex, 409
		}
		for p, v := range params {
			o[p] = v
		}
	} else {
		return ex, 403
	}
	f.Executions = append(f.Executions, ex)
	return ex, 200
}

func (f *S2) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Down {
		http.Error(w, "down", 503)
		return
	}
	if r.URL.Path == "/token" {
		json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 300})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+token {
		http.Error(w, "unauthenticated", 401)
		return
	}
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/actions/"):
		action := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/actions/"), "/apply")
		if ex, ok := f.byKey[r.Header.Get("Idempotency-Key")]; ok && r.Header.Get("Idempotency-Key") != "" {
			json.NewEncoder(w).Encode(ex)
			return
		}
		var body struct {
			Parameters map[string]any `json:"parameters"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		ex, code := f.apply(action, body.Parameters, "service-account-s1apo-hub")
		f.byKey[r.Header.Get("Idempotency-Key")] = ex
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(ex)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/action-executions":
		out := []Execution{}
		for i := len(f.Executions) - 1; i >= 0; i-- {
			e := f.Executions[i]
			if e.Action == r.URL.Query().Get("action") && e.Status == r.URL.Query().Get("status") {
				out = append(out, e)
			}
		}
		json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/objects/"):
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/objects/"), "/")
		o, ok := f.Objects[parts[0]][parts[1]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"properties": o})
	default:
		http.Error(w, "not implemented", 501)
	}
}
