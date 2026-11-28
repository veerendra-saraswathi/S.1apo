package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/audit"
	"github.com/veerendra-saraswathi/S.1apo/internal/hub"
	"github.com/veerendra-saraswathi/S.1apo/internal/pki"
)

// runPKI: s1apo pki init -dir D | s1apo pki issue -dir D -kind K -name N [-dns a,b]
func runPKI(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("pki init | issue")
	}
	fs := flag.NewFlagSet("pki "+args[0], flag.ExitOnError)
	dir := fs.String("dir", "pki", "directory holding the CA")
	kind := fs.String("kind", "", "server, node or operator")
	name := fs.String("name", "", "certificate name: the node id, operator name or server name")
	dns := fs.String("dns", "", "extra DNS names for a server, comma-separated")
	fs.Parse(args[1:])
	switch args[0] {
	case "init":
		if err := pki.Init(*dir); err != nil {
			return err
		}
		fmt.Printf("CA created in %s (ca.pem, ca.key); development only\n", *dir)
	case "issue":
		var names []string
		if *dns != "" {
			names = strings.Split(*dns, ",")
		}
		if err := pki.Issue(*dir, *kind, *name, names...); err != nil {
			return err
		}
		fmt.Printf("issued %s %s: %s/%s.pem\n", *kind, *name, *dir, *name)
	default:
		return fmt.Errorf("pki %s: init or issue", args[0])
	}
	return nil
}

type hubFlags struct {
	url, cert, key, ca *string
}

func addHubFlags(fs *flag.FlagSet) hubFlags {
	return hubFlags{
		url:  fs.String("hub", envOr("S1APO_HUB", "https://localhost:7443"), "hub URL ($S1APO_HUB)"),
		cert: fs.String("cert", envOr("S1APO_CERT", "pki/operator.pem"), "operator certificate ($S1APO_CERT)"),
		key:  fs.String("cert-key", envOr("S1APO_CERT_KEY", "pki/operator.key"), "its key ($S1APO_CERT_KEY)"),
		ca:   fs.String("ca", envOr("S1APO_CA", "pki/ca.pem"), "CA ($S1APO_CA)"),
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func (h hubFlags) call(method, path string, body any, out any) error {
	cfg, err := pki.ClientTLS(*h.cert, *h.key, *h.ca)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: cfg}}
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(*h.url, "/")+path, r)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return fmt.Errorf("hub refused (%d): %s", resp.StatusCode, e.Error)
		}
		return fmt.Errorf("hub: %s", resp.Status)
	}
	return json.Unmarshal(b, out)
}

// runHub: s1apo hub nodes | set NODE NAME VERSION | audit
func runHub(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("hub nodes | set NODE NAME VERSION | audit")
	}
	fs := flag.NewFlagSet("hub "+args[0], flag.ExitOnError)
	h := addHubFlags(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	reason := fs.String("override", "", "set: lift the -lift holds for this release, for this reason (recorded in the audit log)")
	lift := fs.String("lift", "", "set: hold codes to lift, comma-separated, e.g. vehicle_state_unknown")
	parseInterleaved(fs, args[1:])
	switch args[0] {
	case "nodes":
		var nodes []hub.NodeView
		if err := h.call(http.MethodGet, "/v1/nodes", nil, &nodes); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(nodes)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "NODE\tSTATE\tDESIRED\tRUNNING\tHEALTHY\tLAST SEEN\tNOTE")
		for _, n := range nodes {
			var rep hub.Reported
			json.Unmarshal(n.Reported, &rep)
			desired, running := "-", "-"
			if n.Desired != nil {
				desired = n.Desired.Name + " " + n.Desired.Version
			}
			if rep.Current != nil {
				running = rep.Current.Name + " " + rep.Current.Version
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%v\t%s\t%s\n", n.ID, n.State, desired, running, rep.Process.Healthy, n.LastSeen, trim(n.Note, 70))
		}
		return w.Flush()
	case "set":
		if fs.NArg() != 3 {
			return fmt.Errorf("hub set NODE NAME VERSION")
		}
		req := hub.SetRequest{Name: fs.Arg(1), Version: fs.Arg(2)}
		if *reason != "" || *lift != "" {
			req.Override = &struct {
				Reason string   `json:"reason"`
				Lift   []string `json:"lift"`
			}{Reason: *reason, Lift: strings.Split(*lift, ",")}
		}
		var out hub.SetResponse
		if err := h.call(http.MethodPut, "/v1/nodes/"+fs.Arg(0)+"/desired", req, &out); err != nil {
			return err
		}
		d := out.Desired
		fmt.Printf("%s should run %s %s (%s, commit %s), verified by the hub\n",
			fs.Arg(0), d.Name, d.Version, d.Digest[:19], d.Commit[:12])
		for _, r := range out.Hold {
			fmt.Printf("  held for now (%s): %s\n", r.Code, r.Msg)
		}
		return nil
	case "audit":
		var out struct {
			Entries []audit.Entry `json:"entries"`
			Seq     int64         `json:"seq"`
			Head    string        `json:"head"`
		}
		if err := h.call(http.MethodGet, "/v1/audit", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(out)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "SEQ\tTIME\tACTOR\tACTION\tTARGET\tDETAIL")
		for _, e := range out.Entries {
			var detail bytes.Buffer
			json.Compact(&detail, e.Detail)
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", e.Seq, e.Time[:19], e.Actor, e.Action, e.Target, trim(detail.String(), 90))
		}
		w.Flush()
		fmt.Printf("chain verified by the hub: %d entries, head %s\n", out.Seq, out.Head[:16])
		return nil
	}
	return fmt.Errorf("hub %s: nodes, set or audit", args[0])
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// parseInterleaved parses flags wherever they appear among the arguments, so
// "hub set node-1 gw 1.1.0 -override why -lift x" works as well as the
// flags-first form. Positional arguments keep their order.
func parseInterleaved(fs *flag.FlagSet, args []string) {
	var positional []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
	fs.Parse(positional) // no flags left among them; sets fs.Args()
}
