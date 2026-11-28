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
	"syscall"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/hub"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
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
	h, err := hub.New(hub.Config{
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
	fmt.Fprintf(os.Stderr, "s1apo-hub: listening on %s, registry %s\n", *listen, *registry)
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
