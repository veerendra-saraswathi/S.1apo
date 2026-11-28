// Package audit is the hub's append-only, hash-chained log: one JSON object
// per line, each carrying the SHA-256 of the line before it. Changing,
// removing or reordering any line breaks the chain from there on, and Verify
// says where.
//
// The chain shows tampering; it does not prevent it. Whoever can rewrite the
// whole file can rebuild the chain, so the head hash is also reported, to be
// recorded somewhere the hub's host cannot write (D5: S2's audit).
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Genesis is the prev of the first entry.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one line.
type Entry struct {
	Seq    int64           `json:"seq"`
	Time   string          `json:"time"`
	Actor  string          `json:"actor"`  // pki identity, e.g. operator:alice or node:node-1
	Action string          `json:"action"` // e.g. desired.set, desired.refused, node.release_changed
	Target string          `json:"target,omitempty"`
	Detail json.RawMessage `json:"detail,omitempty"`
	Prev   string          `json:"prev"`
}

// Log appends to one file.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	seq  int64
	head string
	now  func() time.Time
}

// Open opens or creates the log, verifying the existing chain first: a hub
// does not append to a log that has been tampered with.
func Open(path string) (*Log, error) {
	seq, head, err := Verify(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, seq: seq, head: head, now: time.Now}, nil
}

// Append writes one entry and syncs it to disk before returning.
func (l *Log) Append(actor, action, target string, detail any) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var raw json.RawMessage
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			return Entry{}, err
		}
		raw = b
	}
	e := Entry{Seq: l.seq + 1, Time: l.now().UTC().Format(time.RFC3339Nano), Actor: actor,
		Action: action, Target: target, Detail: raw, Prev: l.head}
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return Entry{}, err
	}
	if err := l.f.Sync(); err != nil {
		return Entry{}, err
	}
	l.seq, l.head = e.Seq, hash(line)
	return e, nil
}

// Head is the hash of the last line, and its sequence number.
func (l *Log) Head() (int64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

func (l *Log) Close() error { return l.f.Close() }

// Verify reads the log and checks every link. It returns the last sequence
// number and the head hash. An empty or missing log is (0, Genesis).
func Verify(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, Genesis, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	seq, head := int64(0), Genesis
	for n := 1; sc.Scan(); n++ {
		line := sc.Bytes()
		var e Entry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return seq, head, fmt.Errorf("audit: line %d is not an entry: %w", n, err)
		}
		if e.Seq != seq+1 {
			return seq, head, fmt.Errorf("audit: line %d has seq %d, want %d", n, e.Seq, seq+1)
		}
		if e.Prev != head {
			return seq, head, fmt.Errorf("audit: chain broken at line %d (seq %d): the line before it was changed, removed or reordered", n, e.Seq)
		}
		seq, head = e.Seq, hash(line)
	}
	if err := sc.Err(); err != nil {
		return seq, head, err
	}
	return seq, head, nil
}

// Read returns every entry, after Verify.
func Read(path string) ([]Entry, error) {
	if _, _, err := Verify(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, line := range bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func hash(line []byte) string {
	h := sha256.Sum256(line)
	return hex.EncodeToString(h[:])
}
