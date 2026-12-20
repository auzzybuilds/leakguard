package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/verkstaddev/leakguard/internal/rules"
)

// Synthetic credentials are assembled at runtime so no full key literal is
// stored in the repository.
func fakeGitHubToken() string {
	return "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" // leakguard:ignore
}

func fakeAWSKeyID() string {
	return "AK" + "IA" + "Q7R3T9W2X5Z8B4N6"
}

func fakeHighEntropy() string {
	return "Zx9Qm2Lp7Rt4Vw8Kj3Hn6Bc5Yd1Fs0Gu" // leakguard:ignore
}

func fakeStripeKey() string {
	return "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc" // leakguard:ignore
}

func findByRule(findings []Finding, ruleID string) []Finding {
	var out []Finding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestEverySpecificRuleDetects(t *testing.T) {
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" // leakguard:ignore
	lines := map[string]string{
		"github-token":              "token = \"" + fakeGitHubToken() + "\"",
		"github-fine-grained-token": "tok: " + "github" + "_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz", // leakguard:ignore
		"aws-access-key-id":         "id = " + fakeAWSKeyID(),
		"aws-secret-access-key":     "aws_secret_access_key = " + fakeHighEntropy() + "xYz9Ab2C",
		"slack-token":               "slack = " + "xox" + "b-123456789012-abcdefGHIJKLmnop", // leakguard:ignore
		"stripe-live-key":           "key = " + fakeStripeKey(),
		"google-api-key":            "maps = " + "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q", // leakguard:ignore
		"private-key":               "-----BEGIN " + "RSA PRIVATE KEY-----",
		"jwt":                       "auth = " + jwt,
		"generic-secret-assignment": "password = \"" + fakeHighEntropy() + "\"",
		"generic-high-entropy":      "blob = \"" + fakeHighEntropy() + "\"",
	}
	for wantRule, line := range lines {
		findings := ScanData("sample.txt", []byte(line+"\n"), DefaultOptions())
		if len(findByRule(findings, wantRule)) == 0 {
			t.Errorf("rule %s did not fire on %q; got %+v", wantRule, line, findings)
		}
		for _, f := range findings {
			if strings.Contains(f.Redacted, "Zx9Qm2Lp7Rt4Vw8Kj3Hn6Bc5Yd1Fs0Gu") || strings.Contains(f.Redacted, fakeGitHubToken()) { // leakguard:ignore
				t.Errorf("finding leaked full secret: %+v", f)
			}
			if f.Fingerprint == "" || len(f.Fingerprint) != 32 {
				t.Errorf("bad fingerprint: %+v", f)
			}
		}
	}
}

func TestDeduplicatesSpecificOverGeneric(t *testing.T) {
	line := "api_key = \"" + fakeGitHubToken() + "\""
	findings := ScanData("a.txt", []byte(line), DefaultOptions())
	gh := findByRule(findings, "github-token")
	gen := findByRule(findings, "generic-secret-assignment")
	if len(gh) != 1 {
		t.Fatalf("expected one github-token finding, got %+v", findings)
	}
	if len(gen) != 0 {
		t.Fatalf("expected generic rule to be deduplicated, got %+v", gen)
	}
}

func TestRedact(t *testing.T) {
	if got := Redact("short"); strings.Contains(got, "short") {
		t.Errorf("short secret fully exposed: %q", got)
	}
	tok := fakeGitHubToken()
	got := Redact(tok)
	if strings.Contains(got, tok) {
		t.Errorf("redaction exposed full token: %q", got)
	}
	if !strings.HasPrefix(got, "ghp_") || !strings.Contains(got, "***") {
		t.Errorf("unexpected redaction format: %q", got)
	}
}

func TestInlineIgnore(t *testing.T) {
	line := "token = \"" + fakeGitHubToken() + "\" // leakguard:ignore"
	if fs := ScanData("a.txt", []byte(line), DefaultOptions()); len(fs) != 0 {
		t.Fatalf("expected inline ignore to suppress finding, got %+v", fs)
	}
}

func TestPlaceholderValuesIgnored(t *testing.T) {
	lines := []string{
		`password = "your_password_here"`,
		`api_key = "changeme123"`,
		`secret = "{{ vault_secret }}"`,
		`token = "placeholder-token"`,
	}
	for _, line := range lines {
		if fs := ScanData("a.txt", []byte(line), DefaultOptions()); len(fs) != 0 {
			t.Errorf("placeholder line produced findings: %q -> %+v", line, fs)
		}
	}
}

func TestMinSeverityFilter(t *testing.T) {
	line := "blob = \"" + fakeHighEntropy() + "\"\ntoken = \"" + fakeGitHubToken() + "\""
	opts := DefaultOptions()
	opts.MinSeverity = rules.High
	fs := ScanData("a.txt", []byte(line), opts)
	if len(fs) != 1 || fs[0].RuleID != "github-token" {
		t.Fatalf("expected only high finding, got %+v", fs)
	}
}

func TestNoEntropyRemovesEntropyRules(t *testing.T) {
	line := "blob = \"" + fakeHighEntropy() + "\""
	opts := DefaultOptions()
	opts.NoEntropy = true
	if fs := ScanData("a.txt", []byte(line), opts); len(fs) != 0 {
		t.Fatalf("expected no findings with no-entropy, got %+v", fs)
	}
}

func TestFingerprintStableAcrossLineMove(t *testing.T) {
	tok := fakeGitHubToken()
	a := ScanData("a.txt", []byte("token = \""+tok+"\""), DefaultOptions())
	b := ScanData("a.txt", []byte("// header\n// more\ntoken = \""+tok+"\""), DefaultOptions())
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("unexpected findings: %+v / %+v", a, b)
	}
	if a[0].Fingerprint != b[0].Fingerprint {
		t.Errorf("fingerprint changed when line moved: %s vs %s", a[0].Fingerprint, b[0].Fingerprint)
	}
	if a[0].Line == b[0].Line {
		t.Errorf("expected different line numbers")
	}
}

func TestLineAndColumn(t *testing.T) {
	line := "var ok = 1; token = \"" + fakeGitHubToken() + "\""
	fs := ScanData("a.txt", []byte("// first\n"+line+"\n"), DefaultOptions())
	gh := findByRule(fs, "github-token")
	if len(gh) != 1 {
		t.Fatalf("expected one finding, got %+v", fs)
	}
	if gh[0].Line != 2 {
		t.Errorf("line = %d, want 2", gh[0].Line)
	}
	wantCol := strings.Index(line, "ghp_") + 1
	if gh[0].Column != wantCol {
		t.Errorf("column = %d, want %d", gh[0].Column, wantCol)
	}
}

func TestScanPathsIgnoreBinaryOversizeAndNestedIgnore(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tok := fakeGitHubToken()
	mustWrite("src/main.go", []byte("token := \""+tok+"\"\n"))
	mustWrite("bin.dat", []byte("token := \""+tok+"\"\x00binary\n"))
	mustWrite("big.txt", []byte(strings.Repeat("x", 5000)+"\n"))
	mustWrite("vendor/lib.go", []byte("token := \""+tok+"\"\n"))
	mustWrite("secretdir/a.go", []byte("token := \""+tok+"\"\n"))
	mustWrite(".leakguardignore", []byte("secretdir/\n"))
	mustWrite("nested/.leakguardignore", []byte("ignored.go\n"))
	mustWrite("nested/ignored.go", []byte("token := \""+tok+"\"\n"))
	mustWrite("nested/kept.go", []byte("// clean\n"))

	opts := DefaultOptions()
	opts.MaxFileSize = 1024
	res, err := ScanPaths([]string{root}, opts, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 2 {
		t.Errorf("FilesScanned = %d, want 2 (main.go, nested/kept.go)", res.FilesScanned)
	}
	if res.FilesSkipped < 2 {
		t.Errorf("FilesSkipped = %d, want >= 2 (binary + oversize)", res.FilesSkipped)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %+v", res.Findings)
	}
	if !strings.HasSuffix(res.Findings[0].Path, "src/main.go") {
		t.Errorf("unexpected finding path %q", res.Findings[0].Path)
	}
}

func TestScanPathsStdin(t *testing.T) {
	res, err := ScanPaths([]string{"-"}, DefaultOptions(), strings.NewReader("token = \""+fakeGitHubToken()+"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Path != "<stdin>" {
		t.Fatalf("unexpected stdin findings: %+v", res.Findings)
	}
}

func TestScanPathsMissingPath(t *testing.T) {
	if _, err := ScanPaths([]string{filepath.Join(t.TempDir(), "nope")}, DefaultOptions(), strings.NewReader("")); err == nil {
		t.Fatal("expected error for missing path")
	}
}

func TestCleanInputProducesNoFindings(t *testing.T) {
	clean := "# README\n\nThis project has no credentials in it.\nfunc main() { println(\"hello\") }\n"
	if fs := ScanData("README.md", []byte(clean), DefaultOptions()); len(fs) != 0 {
		t.Fatalf("clean input produced findings: %+v", fs)
	}
}
