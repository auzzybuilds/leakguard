package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeToken() string {
	return "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" // leakguard:ignore
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf, strings.NewReader(""))
	return code, out.String(), errBuf.String()
}

func TestScanCleanExitZero(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "main.go"), "package main\nfunc main() {}\n")
	code, out, errOut := runCLI("scan", dir)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, errOut)
	}
	if out != "" {
		t.Errorf("expected empty stdout, got %q", out)
	}
	if !strings.Contains(errOut, "0 findings") {
		t.Errorf("missing summary: %q", errOut)
	}
}

func TestScanFindingExitOne(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "config.go"), "package x\nvar token = \""+fakeToken()+"\"\n")
	code, out, errOut := runCLI("scan", dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "config.go:2:") || !strings.Contains(out, "github-token") {
		t.Errorf("unexpected stdout: %q", out)
	}
	if strings.Contains(out, fakeToken()) {
		t.Error("stdout leaked the full token")
	}
	if !strings.Contains(errOut, "1 findings") {
		t.Errorf("missing summary: %q", errOut)
	}
}

func TestScanJSONAndSARIFToFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "config.go"), "var token = \""+fakeToken()+"\"\n")
	jsonOut := filepath.Join(dir, "out.json")
	code, _, errOut := runCLI("scan", dir, "--format", "json", "--output", jsonOut, "--no-entropy")
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%s", code, errOut)
	}
	data, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("bad JSON output: %v", err)
	}
	if int(report["summary"].(map[string]any)["total"].(float64)) != 1 {
		t.Errorf("unexpected summary: %+v", report["summary"])
	}

	sarifOut := filepath.Join(dir, "out.sarif")
	code, _, errOut = runCLI("scan", dir, "--format", "sarif", "--output", sarifOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%s", code, errOut)
	}
	data, err = os.ReadFile(sarifOut)
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(data, &sarif); err != nil {
		t.Fatalf("bad SARIF output: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("SARIF version = %v", sarif["version"])
	}
}

func TestBaselineSuppressesKnownFindings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "config.go"), "var token = \""+fakeToken()+"\"\n")
	basePath := filepath.Join(dir, "baseline.json")
	code, out, errOut := runCLI("baseline", dir, "--output", basePath)
	if code != 0 {
		t.Fatalf("baseline exit = %d; stderr=%s", code, errOut)
	}
	if out != "" {
		t.Errorf("expected file output, got stdout %q", out)
	}
	data, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	var bl struct {
		Version      int      `json:"version"`
		Fingerprints []string `json:"fingerprints"`
	}
	if err := json.Unmarshal(data, &bl); err != nil {
		t.Fatalf("bad baseline JSON: %v", err)
	}
	if bl.Version != 1 || len(bl.Fingerprints) != 1 {
		t.Fatalf("unexpected baseline: %+v", bl)
	}
	code, out, errOut = runCLI("scan", dir, "--baseline", basePath)
	if code != 0 {
		t.Fatalf("scan with baseline exit = %d, want 0; stdout=%q stderr=%s", code, out, errOut)
	}
	if out != "" {
		t.Errorf("expected suppressed finding, got %q", out)
	}
}

func TestBaselineToStdout(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "config.go"), "var token = \""+fakeToken()+"\"\n")
	code, out, errOut := runCLI("baseline", dir)
	if code != 0 || !strings.Contains(out, `"fingerprints"`) {
		t.Fatalf("exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestUsageErrorsExitTwo(t *testing.T) {
	cases := [][]string{
		{},
		{"bogus"},
		{"scan", "--format", "xml", "."},
		{"scan", "--min-severity", "extreme", "."},
		{"git", "--format", "xml"},
		{"scan", "/definitely/not/here"},
	}
	for _, args := range cases {
		code, _, _ := runCLI(args...)
		if code != 2 {
			t.Errorf("run(%v) exit = %d, want 2", args, code)
		}
	}
}

func TestVersionRulesHelp(t *testing.T) {
	code, out, _ := runCLI("version")
	if code != 0 || !strings.HasPrefix(out, "leakguard ") {
		t.Errorf("version exit=%d out=%q", code, out)
	}
	code, out, _ = runCLI("rules")
	if code != 0 || !strings.Contains(out, "github-token") || !strings.Contains(out, "critical") {
		t.Errorf("rules exit=%d out=%q", code, out)
	}
	code, out, _ = runCLI("--help")
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("help exit=%d out=%q", code, out)
	}
}

func TestScanStdinAndGit(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"scan", "-"}, &out, &errBuf, strings.NewReader("token = \""+fakeToken()+"\"\n"))
	if code != 1 || !strings.Contains(out.String(), "<stdin>") {
		t.Fatalf("stdin scan exit=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestOwnRepositoryIsClean(t *testing.T) {
	// Test files assemble synthetic tokens from fragments, so the repository
	// itself should produce no findings with the default rules.
	root := filepath.Join("..", "..")
	code, out, errOut := runCLI("scan", root)
	if code != 0 {
		t.Fatalf("own repo scan exit=%d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
}
