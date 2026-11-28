// Command s1apo-agent keeps a node on the release a registry tag names.
//
//	s1apo-agent -node gs-01 -key /etc/s1apo/release.pub -state /var/lib/s1apo \
//	    -desired-file /etc/s1apo/desired -listen 127.0.0.1:7070 -- -dry-run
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
	flag.Parse()
	if *node == "" || *key == "" || (*ref == "" && *desired == "") {
		flag.Usage()
		return errors.New("needs -node, -key, and -ref or -desired-file")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	cfg := agent.Config{NodeID: *node, DesiredFile: *desired, Key: pem, StateDir: *state,
		Args: flag.Args(), Interval: *interval, Client: &oci.Client{PlainHTTP: *plain}}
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
