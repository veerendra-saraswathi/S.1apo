package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/veerendra-saraswathi/S.1apo/internal/s2"
)

// S2 joins the hub to S2 (s2/ontologies/fleet-delivery). Each pass:
//
//  1. takes, for each node, the newest approved requestRollout it has not
//     taken yet, and runs it through SetDesired: the hub still verifies the
//     release and applies its rollout policy. Older untaken requests for the
//     same node are superseded, not delivered on the way: a hub that starts
//     with no memory of S2 goes straight to what was last approved. A refusal
//     is reported back on the node's stateNote, so the requester sees why.
//  2. enrols nodes S2 has not seen, and reports a node's state when it
//     changes (not on every check-in: S2 audits every action).
//  3. registers each release a node is assigned, once.
//  4. anchors the hub's audit head whenever the log has grown, so S2's own
//     hash chain holds the hub's.
//
// Every call goes out from the hub; S2 never calls in. What it has done is
// kept in s2.json beside the hub's state, so a restart does not take a
// request twice.
type S2 struct {
	Client   *s2.Client
	HubID    string
	Interval time.Duration
}

type s2State struct {
	// Instance is random, made with the state. It is part of every
	// idempotency key, so a retry by this hub is the same request while a new
	// hub (or one whose state was lost) can never collide with an old one and
	// have S2 replay a stale execution as if it were its own.
	Instance   string            `json:"instance"`
	Processed  map[string]bool   `json:"processed"`  // requestRollout executions taken
	Enrolled   map[string]bool   `json:"enrolled"`   // DeliveryNode objects known to exist
	Registered map[string]bool   `json:"registered"` // DeliveryRelease objects known to exist
	Reported   map[string]string `json:"reported"`   // node -> fingerprint of the last report
	ReportSeq  map[string]int    `json:"report_seq"` // node -> reports made, for idempotency keys
	Notes      map[string]string `json:"notes"`      // node -> why its last S2 request was refused
	AnchorOpen bool              `json:"anchor_open"`
	Anchored   int64             `json:"anchored"` // audit seq last anchored
}

func (h *Hub) s2Path() string { return filepath.Join(h.cfg.StateDir, "s2.json") }

func (h *Hub) loadS2() *s2State {
	st := &s2State{Processed: map[string]bool{}, Enrolled: map[string]bool{}, Registered: map[string]bool{},
		Reported: map[string]string{}, ReportSeq: map[string]int{}, Notes: map[string]string{}}
	if b, err := os.ReadFile(h.s2Path()); err == nil {
		json.Unmarshal(b, st)
	}
	if st.Instance == "" {
		b := make([]byte, 8)
		rand.Read(b)
		st.Instance = hex.EncodeToString(b)
	}
	return st
}

func (h *Hub) saveS2(st *s2State) {
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := h.s2Path() + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o600) == nil {
		os.Rename(tmp, h.s2Path())
	}
}

// RunS2 syncs with S2 every Interval until ctx ends.
func (h *Hub) RunS2(ctx context.Context) {
	t := time.NewTicker(h.cfg.S2.Interval)
	defer t.Stop()
	for {
		if err := h.SyncS2(ctx); err != nil {
			h.cfg.Log.Printf("s2 sync: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SyncS2 makes one pass. It stops at the first error; the next pass carries on
// from what was saved.
func (h *Hub) SyncS2(ctx context.Context) error {
	c := h.cfg.S2.Client
	st := h.loadS2()
	defer h.saveS2(st)

	// 1. approved requests
	execs, err := c.Executions(ctx, "requestRollout", "succeeded", 200)
	if err != nil {
		return fmt.Errorf("reading approved requests: %w", err)
	}
	sort.Slice(execs, func(i, j int) bool { return execs[i].CreatedAt < execs[j].CreatedAt })
	newest := map[string]string{} // node -> id of its newest untaken request
	for _, ex := range execs {
		if !st.Processed[ex.ID] {
			node, _ := ex.Parameters["nodeId"].(string)
			newest[node] = ex.ID
		}
	}
	for _, ex := range execs {
		if st.Processed[ex.ID] {
			continue
		}
		node, _ := ex.Parameters["nodeId"].(string)
		if newest[node] != ex.ID {
			h.cfg.Log.Printf("s2 request %s for %s superseded by a newer approved request", short(ex.ID), node)
			st.Processed[ex.ID] = true
			continue
		}
		release, _ := ex.Parameters["release"].(string)
		name, version, _ := strings.Cut(release, "@")
		actor := fmt.Sprintf("s2:%s (approved by %s; execution %s)", ex.ActorID, ex.ApprovedBy, short(ex.ID))
		if _, _, err := h.SetDesired(ctx, actor, node, name, version, nil); err != nil {
			var nf notFound
			if errors.As(err, &nf) {
				// The node has not checked in yet (a hub just started, say):
				// keep the request for when it does.
				continue
			}
			var retry Retryable
			if errors.As(err, &retry) {
				st.Notes[node] = fmt.Sprintf("S2 request %s for %s is waiting: %v", short(ex.ID), release, err)
				continue
			}
			st.Notes[node] = fmt.Sprintf("S2 request %s for %s was refused by the hub: %v", short(ex.ID), release, err)
		} else {
			delete(st.Notes, node)
		}
		st.Processed[ex.ID] = true
		h.saveS2(st)
	}

	// 2 and 3. nodes and releases
	for _, v := range h.Nodes() {
		var rep Reported
		json.Unmarshal(v.Reported, &rep)
		if !st.Enrolled[v.ID] {
			if _, err := c.Object(ctx, "DeliveryNode", v.ID); s2.NotFound(err) {
				if _, err := c.Apply(ctx, "enrolNode", map[string]any{
					"nodeId": v.ID, "platform": rep.OS + "/" + rep.Arch, "state": strings.ToUpper(v.State),
				}, "s1apo-"+st.Instance+"-enrol-"+v.ID); err != nil {
					return fmt.Errorf("enrolling %s: %w", v.ID, err)
				}
			} else if err != nil {
				return err
			}
			st.Enrolled[v.ID] = true
		}
		for _, d := range []*Desired{v.Desired, v.Released} {
			if d == nil || st.Registered[d.Name+"@"+d.Version] {
				continue
			}
			id := d.Name + "@" + d.Version
			if _, err := c.Object(ctx, "DeliveryRelease", id); s2.NotFound(err) {
				if _, err := c.Apply(ctx, "registerRelease", map[string]any{
					"releaseId": id, "name": d.Name, "version": d.Version, "digest": d.Digest, "commit": d.Commit,
					"dirty": d.Dirty, "buildRecord": d.BuildRecord, "contracts": strings.Join(d.Contracts, ","),
				}, "s1apo-"+st.Instance+"-release-"+id+"-"+short(d.Digest)); err != nil {
					return fmt.Errorf("registering %s: %w", id, err)
				}
			} else if err != nil {
				return err
			}
			st.Registered[id] = true
		}
		params := map[string]any{"nodeId": v.ID, "state": strings.ToUpper(v.State)}
		if rep.Current != nil {
			params["running"] = rep.Current.Name + "@" + rep.Current.Version
		}
		if v.Desired != nil {
			params["desired"] = v.Desired.Name + "@" + v.Desired.Version
		}
		note := v.Note
		if n := st.Notes[v.ID]; n != "" {
			note = strings.TrimPrefix(note+"; "+n, "; ")
		}
		if note != "" {
			params["stateNote"] = note
		}
		fp := fingerprint(params)
		if st.Reported[v.ID] == fp {
			continue
		}
		if v.LastSeen != "" {
			params["lastSeen"] = v.LastSeen
		}
		key := fmt.Sprintf("s1apo-%s-report-%s-%d-%s", st.Instance, v.ID, st.ReportSeq[v.ID], fp[:12])
		if _, err := c.Apply(ctx, "reportNodeState", params, key); err != nil {
			return fmt.Errorf("reporting %s: %w", v.ID, err)
		}
		st.Reported[v.ID] = fp
		st.ReportSeq[v.ID]++
	}

	// 4. the audit head
	seq, head := h.audit.Head()
	if seq > st.Anchored {
		if !st.AnchorOpen {
			if _, err := c.Object(ctx, "HubAuditAnchor", h.cfg.S2.HubID); s2.NotFound(err) {
				if _, err := c.Apply(ctx, "openAuditAnchor", map[string]any{"hubId": h.cfg.S2.HubID},
					"s1apo-"+st.Instance+"-anchor-open-"+h.cfg.S2.HubID); err != nil {
					return fmt.Errorf("opening the audit anchor: %w", err)
				}
			} else if err != nil {
				return err
			}
			st.AnchorOpen = true
		}
		if _, err := c.Apply(ctx, "anchorAudit", map[string]any{
			"hubId": h.cfg.S2.HubID, "seq": seq, "head": head, "anchoredAt": h.cfg.Now().UTC().Format(time.RFC3339),
		}, fmt.Sprintf("s1apo-%s-anchor-%s-%d", st.Instance, h.cfg.S2.HubID, seq)); err != nil {
			return fmt.Errorf("anchoring the audit head: %w", err)
		}
		st.Anchored = seq
	}
	return nil
}

func fingerprint(params map[string]any) string {
	b, _ := json.Marshal(params) // map keys are sorted
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func short(s string) string {
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
