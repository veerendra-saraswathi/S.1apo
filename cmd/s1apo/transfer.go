package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/veerendra-saraswathi/S.1apo/internal/transfer"
)

// runExport: s1apo export -key PUB -registry HOST [-ca CA] -out FILE name@version...
func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	key := fs.String("key", "", "release public key, PEM (required)")
	registry := fs.String("registry", "", "registry to export from (required)")
	ca := fs.String("ca", "", "CA that signs the registry's certificate")
	out := fs.String("out", "", "transfer file to write (required; must not exist)")
	parseInterleaved(fs, args)
	if *key == "" || *registry == "" || *out == "" || fs.NArg() == 0 {
		return fmt.Errorf("export needs -key, -registry, -out and at least one name@version")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	c, err := registryClient(false, *ca)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	idx, err := transfer.Export(context.Background(), c, *registry, fs.Args(), pem, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return err
	}
	st, _ := os.Stat(*out)
	fmt.Printf("wrote %s (%d bytes): %d release(s), each verified\n", *out, st.Size(), len(idx.Releases))
	for _, r := range idx.Releases {
		fmt.Printf("  %s %s  %s\n", r.Name, r.Version, r.Digest)
	}
	return nil
}

// runImport: s1apo import -key PUB -registry HOST [-ca CA] FILE
func runImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	key := fs.String("key", "", "release public key, PEM (required)")
	registry := fs.String("registry", "", "registry to import into (required)")
	ca := fs.String("ca", "", "CA that signs the registry's certificate")
	parseInterleaved(fs, args)
	if *key == "" || *registry == "" || fs.NArg() != 1 {
		return fmt.Errorf("import needs -key, -registry and one transfer file")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	c, err := registryClient(false, *ca)
	if err != nil {
		return err
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	idx, err := transfer.Import(context.Background(), c, *registry, f, pem)
	if err != nil {
		return err
	}
	fmt.Printf("imported %d release(s) into %s, each verified, each with its source digest:\n", len(idx.Releases), *registry)
	for _, r := range idx.Releases {
		fmt.Printf("  %s %s  %s\n", r.Name, r.Version, r.Digest)
	}
	return nil
}
