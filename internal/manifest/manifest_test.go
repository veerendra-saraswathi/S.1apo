package manifest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Every case in the frozen contract gets the same verdict from Parse,
// including the form-only ones the JSON Schema cannot decide.
func TestContractCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "release", "v1", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Manifests []struct {
			Manifest json.RawMessage `json:"manifest"`
			Valid    bool            `json:"valid"`
			Why      string          `json:"why"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Manifests) < 50 {
		t.Fatalf("only %d cases read", len(file.Manifests))
	}
	for _, c := range file.Manifests {
		_, err := Parse(c.Manifest)
		if (err == nil) != c.Valid {
			t.Errorf("%s: valid=%v, Parse said %v", c.Why, c.Valid, err)
		}
	}
}

// What Marshal writes, Parse reads back unchanged.
func TestMarshalRoundTrip(t *testing.T) {
	dirty, size := false, int64(3)
	m := &Manifest{
		Schema: Schema, Name: "mavlink-gateway", Version: "0.1.0", Created: "2026-11-29T10:00:00Z",
		Source: &Source{Repo: "https://github.com/veerendra-saraswathi/S1.a", Commit: "37deca445be21ee35d0c5da665fbc39d5293dba3", Dirty: &dirty},
		Artifacts: []Artifact{{Name: "gateway.env", Kind: "config", Path: "files/gateway.env", Size: &size,
			SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Marshal()
	if string(again) != string(b) {
		t.Fatalf("round trip changed the bytes:\n%s\n%s", b, again)
	}
}

func TestTrailingDataRefused(t *testing.T) {
	if _, err := Parse([]byte(`{"schema":"s1apo.release/v1"} {}`)); err == nil {
		t.Fatal("accepted two JSON values")
	}
}
