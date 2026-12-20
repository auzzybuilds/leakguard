package baseline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/verkstaddev/leakguard/internal/scan"
)

func TestBuildSaveLoadFilterRoundtrip(t *testing.T) {
	findings := []scan.Finding{
		{RuleID: "a", Fingerprint: "fp1"},
		{RuleID: "b", Fingerprint: "fp2"},
		{RuleID: "c", Fingerprint: "fp1"}, // duplicate
		{RuleID: "d", Fingerprint: "fp3"},
	}
	f := Build(findings)
	if f.Version != 1 || len(f.Fingerprints) != 3 {
		t.Fatalf("unexpected baseline: %+v", f)
	}
	want := []string{"fp1", "fp2", "fp3"}
	for i, w := range want {
		if f.Fingerprints[i] != w {
			t.Errorf("fingerprints not sorted/deduped: %+v", f.Fingerprints)
		}
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	remaining := Filter(findings, loaded)
	if len(remaining) != 0 {
		t.Fatalf("baseline should suppress every known finding, got %+v", remaining)
	}
	partial := Filter(findings, map[string]bool{"fp1": true})
	if len(partial) != 2 || partial[0].Fingerprint != "fp2" || partial[1].Fingerprint != "fp3" {
		t.Fatalf("partial baseline filter wrong: %+v", partial)
	}
	// Filtering with an empty baseline keeps everything.
	if got := Filter(findings, map[string]bool{}); len(got) != 4 {
		t.Errorf("empty baseline filtered findings: %+v", got)
	}
}

func TestLoadInvalid(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("expected error for invalid baseline JSON")
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing baseline file")
	}
}
