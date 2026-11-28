package pki

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func files(dir, name string) (string, string) {
	return filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
}

// whoami serves the caller's identity over mTLS, as the hub will.
func whoami(t *testing.T, dir string) *httptest.Server {
	cert, key := files(dir, "hub")
	cfg, err := ServerTLS(cert, key, filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := IdentityOf(r.TLS)
		if err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		fmt.Fprint(w, id)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, dir, client, url string) (string, error) {
	var cert, key string
	if client != "" {
		cert, key = files(dir, client)
	}
	cfg, err := ClientTLS(cert, key, filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func TestMutualTLS(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir); err == nil {
		t.Fatal("replaced a CA")
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(Issue(dir, KindServer, "hub", "hub.localhost"))
	must(Issue(dir, KindNode, "node-1"))
	must(Issue(dir, KindOperator, "alice"))
	if err := Issue(dir, KindNode, "node-1"); err == nil {
		t.Fatal("issued node-1 twice")
	}
	srv := whoami(t, dir)
	url := fmt.Sprintf("https://localhost:%d/", srv.Listener.Addr().(*net.TCPAddr).Port)

	if got, err := get(t, dir, "node-1", url); err != nil || got != "node:node-1" {
		t.Fatalf("node: %q %v", got, err)
	}
	if got, err := get(t, dir, "alice", url); err != nil || got != "operator:alice" {
		t.Fatalf("operator: %q %v", got, err)
	}
	if _, err := get(t, dir, "", url); err == nil {
		t.Fatal("a client with no certificate got in")
	}

	// A certificate from another CA is refused.
	other := t.TempDir()
	must(Init(other))
	must(Issue(other, KindOperator, "mallory"))
	cert, key := files(other, "mallory")
	cfg, _ := ClientTLS(cert, key, filepath.Join(dir, "ca.pem"))
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	if resp, err := c.Get(url); err == nil {
		resp.Body.Close()
		t.Fatal("a certificate from another CA got in")
	}

	// A server certificate cannot be used as a client.
	if _, err := get(t, dir, "hub", url); err == nil {
		t.Fatal("a server certificate worked as a client certificate")
	}
}

func TestIssueRefusals(t *testing.T) {
	dir := t.TempDir()
	if err := Issue(dir, KindNode, "node-1"); err == nil || !strings.Contains(err.Error(), "no CA") {
		t.Fatalf("issued without a CA: %v", err)
	}
	Init(dir)
	for _, c := range []struct{ kind, name string }{{"admin", "x"}, {KindNode, "Node-1"}, {KindNode, "ca"}, {KindNode, "a/b"}} {
		if err := Issue(dir, c.kind, c.name); err == nil {
			t.Errorf("issued %s %q", c.kind, c.name)
		}
	}
	if err := Issue(dir, KindNode, "node-2", "node-2.local"); err == nil {
		t.Error("a client certificate took DNS names")
	}
}
