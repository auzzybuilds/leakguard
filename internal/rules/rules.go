// Package rules defines the built-in secret detectors used by leakguard.
package rules

import "regexp"

// Severity is ordered from lowest to highest.
type Severity int

const (
	Low Severity = iota
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	default:
		return "unknown"
	}
}

// ParseSeverity converts a CLI flag value to a Severity.
func ParseSeverity(v string) (Severity, bool) {
	switch v {
	case "low":
		return Low, true
	case "medium":
		return Medium, true
	case "high":
		return High, true
	case "critical":
		return Critical, true
	default:
		return Low, false
	}
}

// Rule describes one detector. Group is the regexp capture group that holds
// the secret value (0 means the whole match). Entropy, when greater than
// zero, is the minimum Shannon entropy the secret value must have.
type Rule struct {
	ID          string
	Description string
	Severity    Severity
	Regex       *regexp.Regexp
	Group       int
	Entropy     float64
	// RequireMix rejects candidates that do not contain at least one letter
	// and one digit. It is used by the generic high-entropy rule to keep
	// false positives down.
	RequireMix bool
	// PlaceholderAware skips values that look like documentation examples.
	PlaceholderAware bool
	// Keywords is an optional prefilter. When set, the rule's regexp only
	// runs on lines that contain at least one keyword (case-insensitive).
	Keywords []string
}

// All returns the detectors in priority order. Specific rules come first so
// that a token that matches both a specific rule and a generic rule is
// reported once with the specific rule ID.
func All() []Rule {
	return []Rule{
		{
			ID:          "aws-access-key-id",
			Description: "AWS access key ID",
			Severity:    Critical,
			Regex:       regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			Keywords:    []string{"akia", "asia"},
		},
		{
			ID:          "aws-secret-access-key",
			Description: "AWS secret access key",
			Severity:    Critical,
			Regex:       regexp.MustCompile(`(?i)aws(?:_|-)?secret(?:_|-)?(?:access)?(?:_|-)?key["'\s:=]{0,8}([A-Za-z0-9/+=]{40})`),
			Group:       1,
			Entropy:     3.5,
			Keywords:    []string{"secret"},
		},
		{
			ID:          "github-token",
			Description: "GitHub personal access or app token",
			Severity:    Critical,
			Regex:       regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`),
			Keywords:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		},
		{
			ID:          "github-fine-grained-token",
			Description: "GitHub fine-grained personal access token",
			Severity:    Critical,
			Regex:       regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
			Keywords:    []string{"github_pat_"},
		},
		{
			ID:          "slack-token",
			Description: "Slack API token",
			Severity:    High,
			Regex:       regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
			Keywords:    []string{"xox"},
		},
		{
			ID:          "stripe-live-key",
			Description: "Stripe live secret or restricted key",
			Severity:    Critical,
			Regex:       regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`),
			Keywords:    []string{"_live_"},
		},
		{
			ID:          "google-api-key",
			Description: "Google API key",
			Severity:    High,
			Regex:       regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
			Keywords:    []string{"aiza"},
		},
		{
			ID:          "private-key",
			Description: "Private key block (PEM)",
			Severity:    Critical,
			Regex:       regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
			Keywords:    []string{"private key"},
		},
		{
			ID:          "jwt",
			Description: "JSON Web Token",
			Severity:    High,
			Regex:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
			Keywords:    []string{"eyj"},
		},
		{
			ID:               "generic-secret-assignment",
			Description:      "Secret-looking value assigned to a sensitive key",
			Severity:         Medium,
			Regex:            regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']?([^\s"',;]{8,})["']?`),
			Group:            1,
			Entropy:          3.0,
			PlaceholderAware: true,
			Keywords:         []string{"password", "passwd", "pwd", "secret", "token", "api", "access", "auth", "client"},
		},
		{
			ID:               "generic-high-entropy",
			Description:      "High-entropy string that may be a credential",
			Severity:         Low,
			Regex:            regexp.MustCompile(`\b[A-Za-z0-9+/_\-]{24,}={0,2}\b`),
			Entropy:          4.2,
			RequireMix:       true,
			PlaceholderAware: true,
		},
	}
}

// NeedsEntropy reports whether any rule uses an entropy gate.
func NeedsEntropy(rs []Rule) bool {
	for _, r := range rs {
		if r.Entropy > 0 {
			return true
		}
	}
	return false
}

// FilterEntropy returns rules with entropy-gated detectors removed.
func FilterEntropy(rs []Rule) []Rule {
	out := make([]Rule, 0, len(rs))
	for _, r := range rs {
		if r.Entropy > 0 {
			continue
		}
		out = append(out, r)
	}
	return out
}
