// Command s1apo-hub serves the hub API over mutual TLS.
//
//	s1apo-hub -state /var/lib/s1apo-hub -listen :7443 \
//	    -cert hub.pem -cert-key hub.key -ca ca.pem -key release.pub \
//	    -registry registry:5000
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/hub"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
	"github.com/veerendra-saraswathi/S.1apo/internal/s2"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "s1apo-hub:", err)
		os.Exit(1)
	}
}

func run() error {
	state := flag.String("state", "/var/lib/s1apo-hub", "state directory: nodes.json and audit.jsonl")
	listen := flag.String("listen", ":7443", "TLS address")
	cert := flag.String("cert", "", "hub server certificate (required)")
	certKey := flag.String("cert-key", "", "its key (required)")
	ca := flag.String("ca", "", "CA that signs nodes, operators and the registry (required)")
	key := flag.String("key", "", "release public key, PEM (required)")
	registry := flag.String("registry", "", "registry host:port as the hub reaches it (required)")
	forNodes := flag.String("registry-for-nodes", "", "registry host:port as nodes reach it (default: -registry)")
	stale := flag.Duration("stale-after", time.Minute, "a node silent this long is stale")
	opa := flag.String("opa", "", "OPA server serving policies/s1apo, e.g. http://opa:8181 (required unless -no-policy)")
	noPolicy := flag.Bool("no-policy", false, "let every change through, with no rollout policy (development only)")
	sitePath := flag.String("site", "", "site description for the policy, JSON (see deploy/site.json)")
	s2URL := flag.String("s2-url", "", "S2's ontology engine, e.g. http://localhost:8000; joins the hub to S2")
	s2Token := flag.String("s2-token-url", "", "S2's token endpoint, e.g. http://localhost:8080/realms/s2/protocol/openid-connect/token")
	s2Client := flag.String("s2-client-id", "s1apo-hub", "the hub's client in S2's Keycloak")
	s2Secret := flag.String("s2-secret-file", "", "file holding that client's secret")
	hubID := flag.String("hub-id", "hub", "this hub's name in S2 (its HubAuditAnchor)")
	s2Every := flag.Duration("s2-interval", 10*time.Second, "how often to sync with S2")
	requireS2 := flag.Bool("require-s2-approval", false, "take desired state only from requests approved in S2")
	flag.Parse()
	if *cert == "" || *certKey == "" || *ca == "" || *key == "" || *registry == "" {
		flag.Usage()
		return errors.New("needs -cert, -cert-key, -ca, -key and -registry")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	srvTLS, err := pki.ServerTLS(*cert, *certKey, *ca)
	if err != nil {
		return err
	}
	regTLS, err := pki.ClientTLS("", "", *ca)
	if err != nil {
		return err
	}
	var policy hub.Policy
	switch {
	case *opa != "":
		policy = &hub.OPA{URL: *opa, HTTP: &http.Client{Timeout: 5 * time.Second}}
	case *noPolicy:
		fmt.Fprintln(os.Stderr, "s1apo-hub: WARNING: no rollout policy; every change goes through")
	default:
		return errors.New("needs -opa, or -no-policy to run without a rollout policy")
	}
	var site hub.Site
	if *sitePath != "" {
		b, err := os.ReadFile(*sitePath)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&site); err != nil {
			return fmt.Errorf("-site: %w", err)
		}
	}
	var join *hub.S2
	if *s2URL != "" {
		if *s2Token == "" || *s2Secret == "" {
			return errors.New("-s2-url needs -s2-token-url and -s2-secret-file")
		}
		secret, err := os.ReadFile(*s2Secret)
		if err != nil {
			return err
		}
		join = &hub.S2{HubID: *hubID, Interval: *s2Every, Client: &s2.Client{BaseURL: *s2URL, TokenURL: *s2Token,
			ClientID: *s2Client, Secret: strings.TrimSpace(string(secret))}}
	} else if *requireS2 {
		return errors.New("-require-s2-approval needs -s2-url")
	}
	h, err := hub.New(hub.Config{
		S2: join, RequireS2Approval: *requireS2,
		Policy: policy, Site: site,
		StateDir: *state, Registry: *registry, RegistryForNodes: *forNodes, Key: pem, StaleAfter: *stale,
		Client: &oci.Client{HTTP: &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: regTLS}}},
	})
	if err != nil {
		return err
	}
	defer h.Close()
	srv := &http.Server{Addr: *listen, Handler: h.Handler(), TLSConfig: srvTLS, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	if join != nil {
		go h.RunS2(ctx)
		fmt.Fprintf(os.Stderr, "s1apo-hub: joined to S2 at %s as %s (approval required: %v)\n", *s2URL, *s2Client, *requireS2)
	}
	fmt.Fprintf(os.Stderr, "s1apo-hub: listening on %s, registry %s\n", *listen, *registry)
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
