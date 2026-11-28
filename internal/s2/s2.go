// Package s2 is the hub's client for S2's ontology engine: a client-credentials
// token from S2's Keycloak, actions applied with idempotency keys, executions
// listed, objects read. Standard library only.
package s2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Client reaches one S2 tenant as one service account.
type Client struct {
	BaseURL  string // e.g. http://localhost:8000
	TokenURL string // e.g. http://localhost:8080/realms/s2/protocol/openid-connect/token
	ClientID string
	Secret   string
	HTTP     *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// Execution is an action execution, as S2 lists it.
type Execution struct {
	ID         string         `json:"id"`
	Action     string         `json:"action"`
	Status     string         `json:"status"` // pending_approval, rejected, succeeded, failed
	Parameters map[string]any `json:"parameters"`
	ActorID    string         `json:"actor_id"`
	ActorType  string         `json:"actor_type"`
	ApprovedBy string         `json:"approved_by"`
	CreatedAt  string         `json:"created_at"`
	Error      map[string]any `json:"error"`
}

// Error is an S2 answer other than success.
type Error struct {
	Status int
	Body   string
}

func (e *Error) Error() string { return fmt.Sprintf("s2: %d %s", e.Status, e.Body) }

// NotFound reports whether err is S2 saying 404.
func NotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// Token returns a valid access token, fetching a new one a minute before
// the old one expires.
func (c *Client) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Until(c.expires) > time.Minute {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.Secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http().Do(req)
	if err != nil {
		return "", fmt.Errorf("s2 token: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("s2 token: %s %s", resp.Status, bytes.TrimSpace(b))
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &t); err != nil || t.AccessToken == "" {
		return "", fmt.Errorf("s2 token: no access_token in the answer")
	}
	c.token, c.expires = t.AccessToken, time.Now().Add(time.Duration(t.ExpiresIn)*time.Second)
	return c.token, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, header map[string]string, out any) error {
	tok, err := c.Token(ctx)
	if err != nil {
		return err
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("s2: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return &Error{Status: resp.StatusCode, Body: string(bytes.TrimSpace(b))}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Apply requests an action. key makes a retry the same request: S2 answers a
// repeat with the first execution instead of running it again.
func (c *Client) Apply(ctx context.Context, action string, params map[string]any, key string) (*Execution, error) {
	var ex Execution
	err := c.do(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(action)+"/apply",
		map[string]any{"parameters": params}, map[string]string{"Idempotency-Key": key}, &ex)
	if err != nil {
		return nil, err
	}
	if ex.Status == "failed" {
		return &ex, fmt.Errorf("s2: %s failed: %v", action, ex.Error)
	}
	return &ex, nil
}

// Executions lists executions of action with status, newest first.
func (c *Client) Executions(ctx context.Context, action, status string, limit int) ([]Execution, error) {
	q := url.Values{"action": {action}, "status": {status}, "limit": {fmt.Sprint(limit)}}
	var out []Execution
	err := c.do(ctx, http.MethodGet, "/v1/action-executions?"+q.Encode(), nil, nil, &out)
	return out, err
}

// Object reads one object's properties.
func (c *Client) Object(ctx context.Context, objectType, key string) (map[string]any, error) {
	var out struct {
		Properties map[string]any `json:"properties"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/objects/"+url.PathEscape(objectType)+"/"+url.PathEscape(key), nil, nil, &out)
	return out.Properties, err
}
