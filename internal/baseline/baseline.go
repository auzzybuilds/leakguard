// Package baseline stores accepted finding fingerprints.
package baseline

import (
	"encoding/json"
	"os"
	"sort"

	"github.com/auzzybuilds/leakguard/internal/scan"
)

// File is the on-disk baseline format.
type File struct {
	Version      int      `json:"version"`
	Fingerprints []string `json:"fingerprints"`
}

// Load reads a baseline file and returns the fingerprint set.
func Load(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(f.Fingerprints))
	for _, fp := range f.Fingerprints {
		set[fp] = true
	}
	return set, nil
}

// Build creates a sorted, de-duplicated baseline from findings.
func Build(findings []scan.Finding) File {
	seen := map[string]bool{}
	fps := make([]string, 0, len(findings))
	for _, f := range findings {
		if f.Fingerprint == "" || seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		fps = append(fps, f.Fingerprint)
	}
	sort.Strings(fps)
	return File{Version: 1, Fingerprints: fps}
}

// Save writes a baseline file with a trailing newline.
func Save(path string, f File) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

// Filter removes findings whose fingerprint is in the baseline.
func Filter(findings []scan.Finding, base map[string]bool) []scan.Finding {
	if len(base) == 0 {
		return findings
	}
	out := make([]scan.Finding, 0, len(findings))
	for _, f := range findings {
		if base[f.Fingerprint] {
			continue
		}
		out = append(out, f)
	}
	return out
}
