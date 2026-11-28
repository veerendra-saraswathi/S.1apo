package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T) (string, string) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range []string{"desired.set", "node.release_changed", "desired.refused"} {
		if _, err := l.Append("operator:alice", a, "node-1", map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	_, head := l.Head()
	l.Close()
	return p, head
}

func TestChain(t *testing.T) {
	p, head := write(t)
	seq, h, err := Verify(p)
	if err != nil || seq != 3 || h != head {
		t.Fatalf("verify: %d %s %v", seq, h, err)
	}
	// Reopening continues the chain.
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := l.Append("node:node-1", "node.checkin", "node-1", nil)
	l.Close()
	if e.Seq != 4 || e.Prev != head {
		t.Fatalf("continued entry: %+v", e)
	}
	if entries, err := Read(p); err != nil || len(entries) != 4 {
		t.Fatalf("read: %d %v", len(entries), err)
	}
}

func TestTamperingFound(t *testing.T) {
	cases := map[string]struct {
		change func([][]byte) [][]byte
		want   string
	}{
		"a field changed": {func(l [][]byte) [][]byte {
			l[0] = bytes.Replace(l[0], []byte("alice"), []byte("mallo"), 1)
			return l
		}, "chain broken at line 2"},
		"a line removed": {func(l [][]byte) [][]byte { return append(l[:1], l[2:]...) }, "seq 3, want 2"},
		"two lines swapped": {func(l [][]byte) [][]byte {
			l[1], l[2] = l[2], l[1]
			return l
		}, "seq 3, want 2"},
		"a line appended by hand": {func(l [][]byte) [][]byte {
			return append(l, []byte(`{"seq":4,"time":"x","actor":"operator:mallory","action":"desired.set","prev":"`+Genesis+`"}`))
		}, "chain broken at line 4"},
		"an unknown field": {func(l [][]byte) [][]byte {
			l[2] = bytes.Replace(l[2], []byte(`{"seq"`), []byte(`{"x":1,"seq"`), 1)
			return l
		}, "not an entry"},
	}
	for name, c := range cases {
		p, _ := write(t)
		b, _ := os.ReadFile(p)
		lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
		lines = c.change(lines)
		os.WriteFile(p, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)
		if _, _, err := Verify(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
		if _, err := Open(p); err == nil {
			t.Errorf("%s: opened a tampered log for appending", name)
		}
	}
}
