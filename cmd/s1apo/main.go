// Command s1apo builds and verifies release bundles.
//
//	s1apo bundle -name mavlink-gateway -version 0.1.0 \
//	    -repo https://github.com/veerendra-saraswathi/S1.a \
//	    -contract telemetry/v1 -binary bin/mavlink-gateway-linux-arm64 \
//	    -out dist/mavlink-gateway-0.1.0
//	cosign sign-blob ... (see the Makefile's sign target)
//	s1apo verify -key keys/cosign.pub dist/mavlink-gateway-0.1.0
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/bundle"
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
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "s1apo:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: s1apo bundle [flags] | s1apo verify -key PUB DIR")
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
