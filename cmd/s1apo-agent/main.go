// Command s1apo-agent keeps a node on the release a registry tag names.
//
//	s1apo-agent -node gs-01 -key /etc/s1apo/release.pub -state /var/lib/s1apo \
//	    -hub https://hub:7443 -cert node.pem -cert-key node.key -ca ca.pem -- -dry-run
//
// Without -hub, -ref or -desired-file names the release (development only).
//
// Arguments after -- go to the installed binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/agent"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "s1apo-agent:", err)
		os.Exit(1)
	}
}

func run() error {
	node := flag.String("node", "", "node id (required)")
	ref := flag.String("ref", "", "desired release, host/repo:tag (or -desired-file)")
	desired := flag.String("desired-file", "", "file holding the desired release, re-read every pass")
	key := flag.String("key", "", "release public key, PEM (required)")
	state := flag.String("state", "/var/lib/s1apo", "state directory")
	listen := flag.String("listen", "127.0.0.1:7070", "address for GET /status and /healthz (empty: none)")
	interval := flag.Duration("interval", 15*time.Second, "how often to check the registry")
	plain := flag.Bool("plain-http", false, "plain http to a registry on localhost")
	hubURL := flag.String("hub", "", "hub URL, e.g. https://hub:7443")
	cert := flag.String("cert", "", "node certificate, for the hub")
	certKey := flag.String("cert-key", "", "its key")
	ca := flag.String("ca", "", "CA for the hub's and the registry's certificates")
	facts := flag.String("facts-url", "", "the gateway's vehicle status, e.g. http://127.0.0.1:14560/vehicles")
	health := flag.String("health-url", "", "the release's health check: after each switch it must answer 200 at the end of the probation, or the node rolls back")
	probation := flag.Duration("probation", 20*time.Second, "how long a new release must stay up and healthy before it counts")
	flag.Parse()
	if *node == "" || *key == "" || (*ref == "" && *desired == "" && *hubURL == "") {
		flag.Usage()
		return errors.New("needs -node, -key, and -hub (or -ref / -desired-file in development)")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	client := &oci.Client{PlainHTTP: *plain}
	cfg := agent.Config{NodeID: *node, DesiredFile: *desired, Key: pem, StateDir: *state,
		Args: flag.Args(), Interval: *interval, Client: client, FactsURL: *facts,
		HealthURL: *health, HealthyAfter: *probation}
	if *ca != "" {
		regTLS, err := pki.ClientTLS("", "", *ca)
		if err != nil {
			return err
		}
		client.HTTP = &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: regTLS}}
	}
	if *hubURL != "" {
		if *cert == "" || *certKey == "" || *ca == "" {
			return errors.New("-hub needs -cert, -cert-key and -ca")
		}
		hubTLS, err := pki.ClientTLS(*cert, *certKey, *ca)
		if err != nil {
			return err
		}
		cfg.Hub = &agent.HubClient{URL: *hubURL,
			HTTP: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: hubTLS}}}
	}
	if *ref != "" {
		if cfg.Ref, err = oci.ParseRef(strings.TrimSpace(*ref)); err != nil {
			return err
		}
	}
	a, err := agent.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if *listen != "" {
		srv := &http.Server{Addr: *listen, Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "s1apo-agent: status server:", err)
			}
		}()
		defer srv.Close()
	}
	return a.Run(ctx)
}
