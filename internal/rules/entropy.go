package rules

import (
	"math"
	"strings"
)

// Entropy returns the Shannon entropy of s in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// IsPlaceholder reports whether a candidate value looks like documentation
// or example text rather than a live credential.
func IsPlaceholder(v string) bool {
	low := strings.ToLower(v)
	markers := []string{
		"example", "changeme", "placeholder", "your_", "your-", "dummy",
		"replace_me", "replace-me", "redacted", "fake", "sample", "test_",
		"{{", "}}", "${", "<", ">", "***", "xxxx", "todo",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	// Repeated single character (for example aaaa...) is not a secret.
	unique := map[byte]struct{}{}
	for i := 0; i < len(v); i++ {
		unique[v[i]] = struct{}{}
	}
	if len(unique) <= 2 && len(v) > 8 {
		return true
	}
	return false
}

// HasLetterAndDigit reports whether s contains at least one ASCII letter and
// at least one digit.
func HasLetterAndDigit(s string) bool {
	var letter, digit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letter = true
		}
	}
	return letter && digit
}
