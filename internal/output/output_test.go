package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/verkstaddev/leakguard/internal/scan"
)

func sampleResult() scan.Result {
	return scan.Result{
		Findings: []scan.Finding{
			{
				RuleID: "github-token", Description: "GitHub personal access or app token",
				Severity: "critical", Path: "src/config.go", Line: 12, Column: 9,
				Redacted: "ghp_***Q7 (len=40)", Fingerprint: "abcdef0123456789abcdef0123456789",
			},
			{
				RuleID: "generic-high-entropy", Description: "High-entropy string that may be a credential",
				Severity: "low", Path: "src/other.go", Line: 3, Column: 1,
				Redacted: "Zx9Q***Gu (len=32)", Fingerprint: "1234567890abcdef1234567890abcdef",
				Commit: "0123456789abcdef0123456789abcdef01234567",
			},
		},
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	if err := Write("text", &buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "src/config.go:12:9") || !strings.Contains(out, "CRITICAL") || !strings.Contains(out, "github-token") {
		t.Errorf("unexpected text output:\n%s", out)
	}
	if !strings.Contains(out, "commit=01234567") {
		t.Errorf("expected short commit in text output:\n%s", out)
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Write("json", &buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Version  string `json:"version"`
		Findings []struct {
			RuleID      string `json:"ruleId"`
			Fingerprint string `json:"fingerprint"`
		} `json:"findings"`
		Summary struct {
			Total      int            `json:"total"`
			BySeverity map[string]int `json:"bySeverity"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if parsed.Version != "1" || len(parsed.Findings) != 2 || parsed.Summary.Total != 2 {
		t.Errorf("unexpected JSON report: %+v", parsed)
	}
	if parsed.Summary.BySeverity["critical"] != 1 || parsed.Summary.BySeverity["low"] != 1 {
		t.Errorf("unexpected severity summary: %+v", parsed.Summary.BySeverity)
	}
}

func TestWriteJSONEmptyIsArrayNotNull(t *testing.T) {
	var buf bytes.Buffer
	if err := Write("json", &buf, scan.Result{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("empty findings should serialize as []:\n%s", buf.String())
	}
}

func TestWriteSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := Write("sarif", &buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("version = %v, want 2.1.0", doc["version"])
	}
	if !strings.Contains(doc["$schema"].(string), "sarif-2.1.0") {
		t.Errorf("unexpected schema: %v", doc["$schema"])
	}
	runs := doc["runs"].([]any)
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "leakguard" {
		t.Errorf("driver name = %v", driver["name"])
	}
	rulesList := driver["rules"].([]any)
	if len(rulesList) < 10 {
		t.Errorf("expected built-in rules in SARIF, got %d", len(rulesList))
	}
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	first := results[0].(map[string]any)
	if first["ruleId"] != "github-token" || first["level"] != "error" {
		t.Errorf("unexpected first result: %+v", first)
	}
	loc := first["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	region := loc["region"].(map[string]any)
	if region["startLine"].(float64) != 12 || region["startColumn"].(float64) != 9 {
		t.Errorf("unexpected region: %+v", region)
	}
	fp := first["partialFingerprints"].(map[string]any)
	if fp["leakguard/v1"] != "abcdef0123456789abcdef0123456789" {
		t.Errorf("unexpected partialFingerprints: %+v", fp)
	}
	second := results[1].(map[string]any)
	if second["level"] != "note" {
		t.Errorf("low severity should map to note, got %v", second["level"])
	}
}

func TestWriteUnknownFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write("xml", &buf, sampleResult()); err == nil {
		t.Fatal("expected error for unknown format")
	}
}
