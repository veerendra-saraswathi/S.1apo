// Command s1apo builds and verifies release bundles.
//
//	s1apo bundle -name mavlink-gateway -version 0.1.0 \
//	    -repo https://github.com/veerendra-saraswathi/S1.a \
//	    -contract telemetry/v1 -binary bin/mavlink-gateway-linux-arm64 \
//	    -out dist/mavlink-gateway-0.1.0
//	cosign sign-blob ... (see the Makefile's sign target)
//	s1apo verify -key keys/cosign.pub dist/mavlink-gateway-0.1.0
//	s1apo push -key keys/cosign.pub -registry localhost:5000 -plain-http dist/mavlink-gateway-0.1.0
//	s1apo pull -key keys/cosign.pub -plain-http localhost:5000/s1apo/mavlink-gateway:0.1.0 DIR
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
	"github.com/veerendra-saraswathi/S.1apo/internal/oci"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "bundle":
		err = runBundle(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "push":
		err = runPush(os.Args[2:])
	case "pull":
		err = runPull(os.Args[2:])
	case "pki":
		err = runPKI(os.Args[2:])
	case "hub":
		err = runHub(os.Args[2:])
	case "export":
		err = runExport(os.Args[2:])
	case "import":
		err = runImport(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "s1apo:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: s1apo bundle | verify | push | pull | export | import | pki init|issue | hub nodes|set|audit")
	os.Exit(2)
}

func runBundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ExitOnError)
	var o bundle.Options
	var contracts, binaries, configs, models list
	created := fs.String("created", "", "RFC 3339 time to record (default: now, UTC)")
	fs.StringVar(&o.Name, "name", "", "component released (required)")
	fs.StringVar(&o.Version, "version", "", "semantic version (required)")
	fs.StringVar(&o.Repo, "repo", "", "https URL of the source repository (required)")
	fs.StringVar(&o.BuildRecord, "build-record", "", "S2 build record, e.g. BLD-GW-e4eee545ac21")
	fs.StringVar(&o.Commit, "commit", "", "source commit; needed only if no binary records it, and must agree if one does")
	fs.BoolVar(&o.Dirty, "dirty", false, "with -commit: the files came from a tree with uncommitted changes")
	fs.BoolVar(&o.AllowDirty, "allow-dirty", false, "allow a development bundle from a dirty tree (marked dirty)")
	fs.StringVar(&o.Out, "out", "", "bundle directory to create (required; must not exist)")
	fs.Var(&contracts, "contract", "contract the release speaks, family/vN (repeatable)")
	fs.Var(&binaries, "binary", "Go binary; os, arch and commit are read from it (repeatable)")
	fs.Var(&configs, "config", "configuration file (repeatable)")
	fs.Var(&models, "model", "model file (repeatable)")
	fs.Parse(args)
	if fs.NArg() != 0 || o.Name == "" || o.Version == "" || o.Repo == "" || o.Out == "" {
		fs.Usage()
		return fmt.Errorf("bundle needs -name, -version, -repo and -out, and takes no arguments")
	}
	o.Contracts, o.Binaries, o.Configs, o.Models = contracts, binaries, configs, models
	o.Created = time.Now()
	if *created != "" {
		t, err := time.Parse(time.RFC3339, *created)
		if err != nil {
			return fmt.Errorf("-created: %w", err)
		}
		o.Created = t
	}
	m, err := bundle.Build(o)
	if err != nil {
		return err
	}
	fmt.Printf("wrote %s: %s %s from %s@%s, %d artifacts, unsigned\n",
		o.Out, m.Name, m.Version, m.Source.Repo, m.Source.Commit[:12], len(m.Artifacts))
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	key := fs.String("key", "", "release public key, PEM (required)")
	fs.Parse(args)
	if *key == "" || fs.NArg() != 1 {
		return fmt.Errorf("verify needs -key and one bundle directory")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	m, err := bundle.Verify(fs.Arg(0), pem)
	if err != nil {
		return err
	}
	dirty := ""
	if *m.Source.Dirty {
		dirty = " (DIRTY tree)"
	}
	fmt.Printf("verified %s: %s %s, %s@%s%s\n", fs.Arg(0), m.Name, m.Version, m.Source.Repo, m.Source.Commit[:12], dirty)
	for _, a := range m.Artifacts {
		target := ""
		if a.OS != "" {
			target = " " + a.OS + "/" + a.Arch
		}
		fmt.Printf("  %-7s %-24s%s  %d bytes  sha256 %s\n", a.Kind, a.Name, target, *a.Size, a.SHA256[:16])
	}
	return nil
}

// runPush publishes a bundle, after verifying it: a registry never holds a
// bundle its own key does not verify.
func runPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ExitOnError)
	key := fs.String("key", "", "release public key, PEM (required)")
	registry := fs.String("registry", "", "registry host[:port] (required)")
	plain := fs.Bool("plain-http", false, "plain http (a registry on localhost only)")
	ca := fs.String("ca", "", "CA that signs the registry's certificate")
	fs.Parse(args)
	if *key == "" || *registry == "" || fs.NArg() != 1 {
		return fmt.Errorf("push needs -key, -registry and one bundle directory")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	m, err := bundle.Verify(fs.Arg(0), pem)
	if err != nil {
		return err
	}
	ref := oci.Ref{Host: *registry, Repo: "s1apo/" + m.Name, Tag: m.Version}
	c, err := registryClient(*plain, *ca)
	if err != nil {
		return err
	}
	d, err := c.Push(context.Background(), ref, fs.Arg(0), m)
	if err != nil {
		return err
	}
	fmt.Printf("pushed %s@%s\n", ref, d)
	return nil
}

// runPull fetches a release and verifies it; a bundle that does not verify is
// removed.
func runPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ExitOnError)
	key := fs.String("key", "", "release public key, PEM (required)")
	plain := fs.Bool("plain-http", false, "plain http (a registry on localhost only)")
	ca := fs.String("ca", "", "CA that signs the registry's certificate")
	fs.Parse(args)
	if *key == "" || fs.NArg() != 2 {
		return fmt.Errorf("pull needs -key, a reference and a directory to create")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	ref, err := oci.ParseRef(fs.Arg(0))
	if err != nil {
		return err
	}
	c, err := registryClient(*plain, *ca)
	if err != nil {
		return err
	}
	d, err := c.Pull(context.Background(), ref, fs.Arg(1))
	if err != nil {
		return err
	}
	m, err := bundle.Verify(fs.Arg(1), pem)
	if err != nil {
		os.RemoveAll(fs.Arg(1))
		return fmt.Errorf("%w (removed %s)", err, fs.Arg(1))
	}
	fmt.Printf("pulled and verified %s@%s: %s %s, %d artifacts\n", ref, d, m.Name, m.Version, len(m.Artifacts))
	return nil
}

func registryClient(plain bool, ca string) (*oci.Client, error) {
	c := &oci.Client{PlainHTTP: plain}
	if ca != "" {
		cfg, err := pki.ClientTLS("", "", ca)
		if err != nil {
			return nil, err
		}
		c.HTTP = &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{TLSClientConfig: cfg}}
	}
	return c, nil
}
