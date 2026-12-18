package rules

import (
	"math"
	"testing"
)

func TestSeverityStringAndParse(t *testing.T) {
	cases := []struct {
		sev Severity
		str string
	}{
		{Low, "low"}, {Medium, "medium"}, {High, "high"}, {Critical, "critical"},
	}
	for _, c := range cases {
		if got := c.sev.String(); got != c.str {
			t.Fatalf("Severity(%d).String() = %q, want %q", c.sev, got, c.str)
		}
		got, ok := ParseSeverity(c.str)
		if !ok || got != c.sev {
			t.Fatalf("ParseSeverity(%q) = %v, %v", c.str, got, ok)
		}
	}
	if _, ok := ParseSeverity("bogus"); ok {
		t.Fatal("ParseSeverity accepted invalid value")
	}
}

func TestEntropy(t *testing.T) {
	if got := Entropy(""); got != 0 {
		t.Fatalf("Entropy(empty) = %v, want 0", got)
	}
	if got := Entropy("aaaaaaaa"); got != 0 {
		t.Fatalf("Entropy(repeated) = %v, want 0", got)
	}
	if got := Entropy("ab"); math.Abs(got-1.0) > 1e-9 {
		t.Fatalf("Entropy(ab) = %v, want 1", got)
	}
	if got := Entropy("abcd"); math.Abs(got-2.0) > 1e-9 {
		t.Fatalf("Entropy(abcd) = %v, want 2", got)
	}
	// Random-looking token should have high entropy.
	tok := "Zx9Qm2Lp7Rt4Vw8Kj3Hn6Bc5Yd1Fs0Gu" // leakguard:ignore
	if got := Entropy(tok); got < 4.2 {
		t.Fatalf("Entropy(token) = %v, want >= 4.2", got)
	}
}

func TestIsPlaceholder(t *testing.T) {
	placeholders := []string{
		"your_api_key_here", "changeme", "EXAMPLE_VALUE", "{{secret}}",
		"${TOKEN}", "<token>", "placeholder123", "xxxxxxxxxxxx", "replace_me_now",
		"aaaaaaaaaaaa",
	}
	for _, v := range placeholders {
		if !IsPlaceholder(v) {
			t.Errorf("IsPlaceholder(%q) = false, want true", v)
		}
	}
	real := []string{"Zx9Qm2Lp7Rt4Vw8Kj3Hn6Bc5Yd1Fs0Gu", "9f8a7B6c5D4e3F2g1H0i"} // leakguard:ignore
	for _, v := range real {
		if IsPlaceholder(v) {
			t.Errorf("IsPlaceholder(%q) = true, want false", v)
		}
	}
}

func TestHasLetterAndDigit(t *testing.T) {
	cases := map[string]bool{
		"abc123": true, "abcdef": false, "123456": false, "": false, "A1": true,
	}
	for in, want := range cases {
		if got := HasLetterAndDigit(in); got != want {
			t.Errorf("HasLetterAndDigit(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestAllRulesHaveUniqueIDsAndCompile(t *testing.T) {
	seen := map[string]bool{}
	all := All()
	if len(all) < 10 {
		t.Fatalf("expected at least 10 rules, got %d", len(all))
	}
	for _, r := range all {
		if r.ID == "" || r.Description == "" || r.Regex == nil {
			t.Errorf("incomplete rule: %+v", r)
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule ID %q", r.ID)
		}
		seen[r.ID] = true
		if r.Group > r.Regex.NumSubexp() {
			t.Errorf("rule %s: Group %d exceeds subexpressions %d", r.ID, r.Group, r.Regex.NumSubexp())
		}
	}
}

func TestFilterEntropy(t *testing.T) {
	if !NeedsEntropy(All()) {
		t.Fatal("expected at least one entropy rule")
	}
	filtered := FilterEntropy(All())
	for _, r := range filtered {
		if r.Entropy > 0 {
			t.Errorf("FilterEntropy kept entropy rule %s", r.ID)
		}
	}
	if len(filtered) >= len(All()) {
		t.Fatal("FilterEntropy did not remove any rules")
	}
}

func TestSpecificRegexesMatchConstructedTokens(t *testing.T) {
	// Tokens are assembled from fragments; no complete key literal is stored.
	gi := "gh" + "p_"
	tok := gi + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" // leakguard:ignore
	for _, r := range All() {
		if r.ID == "github-token" {
			if len(tok) < 40 {
				t.Fatalf("test token too short: %d", len(tok))
			}
			if !r.Regex.MatchString(tok) {
				t.Fatalf("github-token did not match constructed token")
			}
		}
		if r.ID == "private-key" {
			header := "-----BEGIN RSA " + "PRIVATE KEY-----"
			if !r.Regex.MatchString(header) {
				t.Fatalf("private-key did not match header")
			}
		}
		if r.ID == "aws-access-key-id" {
			key := "AK" + "IA" + "Q7R3T9W2X5Z8B4N6"
			if !r.Regex.MatchString(key) {
				t.Fatalf("aws-access-key-id did not match constructed key")
			}
		}
	}
}
