// Package scan walks files, streams git history and runs the secret rules.
package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/verkstaddev/leakguard/internal/ignore"
	"github.com/verkstaddev/leakguard/internal/rules"
)

// Finding is one potential secret.
type Finding struct {
	RuleID      string `json:"ruleId"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	Redacted    string `json:"redacted"`
	Fingerprint string `json:"fingerprint"`
	Commit      string `json:"commit,omitempty"`
}

// Result is the outcome of a scan.
type Result struct {
	Findings       []Finding
	FilesScanned   int
	BytesScanned   int64
	FilesSkipped   int
	CommitsScanned int
}

// Options controls a file scan.
type Options struct {
	Rules       []rules.Rule
	MaxFileSize int64
	Matcher     *ignore.Matcher
	NoEntropy   bool
	MinSeverity rules.Severity
}

// DefaultOptions returns the standard scan configuration.
func DefaultOptions() Options {
	return Options{
		Rules:       rules.All(),
		MaxFileSize: 2 << 20,
		MinSeverity: rules.Low,
	}
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true,
	"venv": true, "__pycache__": true, ".hg": true, ".svn": true,
}

// Redact returns a preview that never reveals the full secret.
func Redact(secret string) string {
	n := len(secret)
	switch {
	case n == 0:
		return ""
	case n <= 4:
		return fmt.Sprintf("*** (len=%d)", n)
	case n <= 10:
		return fmt.Sprintf("%s*** (len=%d)", secret[:2], n)
	default:
		return fmt.Sprintf("%s***%s (len=%d)", secret[:4], secret[n-2:], n)
	}
}

// Fingerprint returns a stable identifier for a finding. It depends on the
// rule, the path and the secret value, not on the line number, so moving code
// does not invalidate a baseline entry.
func Fingerprint(ruleID, path, secret string) string {
	h := sha256.New()
	h.Write([]byte(ruleID))
	h.Write([]byte{0})
	h.Write([]byte(filepath.ToSlash(path)))
	h.Write([]byte{0})
	h.Write([]byte(secret))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

type rawMatch struct {
	rule   rules.Rule
	secret string
	col    int
}

func scanLine(line string, findings *[]Finding, path, commit string, lineNo int, rs []rules.Rule, minSeverity rules.Severity) {
	if strings.Contains(line, "leakguard:ignore") {
		return
	}
	line = strings.TrimSuffix(line, "\r")
	seen := make(map[string]bool)
	var lowerLine string
	lowerReady := false
	emit := func(r rules.Rule, start, end int) {
		key := fmt.Sprintf("%d:%d", start, end)
		if seen[key] {
			return
		}
		seen[key] = true
		secret := line[start:end]
		*findings = append(*findings, Finding{
			RuleID:      r.ID,
			Description: r.Description,
			Severity:    r.Severity.String(),
			Path:        filepath.ToSlash(path),
			Line:        lineNo,
			Column:      start + 1,
			Redacted:    Redact(secret),
			Fingerprint: Fingerprint(r.ID, path, secret),
			Commit:      commit,
		})
	}
	for _, r := range rs {
		if r.Severity < minSeverity {
			continue
		}
		if r.ID == "generic-high-entropy" {
			scanHighEntropy(line, r, minSeverity, emit)
			continue
		}
		if len(r.Keywords) > 0 {
			if !lowerReady {
				lowerLine = strings.ToLower(line)
				lowerReady = true
			}
			found := false
			for _, kw := range r.Keywords {
				if strings.Contains(lowerLine, kw) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		matches := r.Regex.FindAllStringSubmatchIndex(line, -1)
		for _, m := range matches {
			start, end := m[0], m[1]
			if r.Group > 0 {
				if 2*r.Group+1 >= len(m) || m[2*r.Group] < 0 {
					continue
				}
				start, end = m[2*r.Group], m[2*r.Group+1]
			}
			if start < 0 || end > len(line) || start >= end {
				continue
			}
			secret := line[start:end]
			if r.Entropy > 0 && rules.Entropy(secret) < r.Entropy {
				continue
			}
			if r.RequireMix && !rules.HasLetterAndDigit(secret) {
				continue
			}
			if r.PlaceholderAware && rules.IsPlaceholder(secret) {
				continue
			}
			emit(r, start, end)
		}
	}
}

func isHighEntropyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '_' || c == '-'
}

// scanHighEntropy finds long base64-like runs with a single linear pass over
// the line. This is much faster than running a regular expression over every
// line and matches the same candidates.
func scanHighEntropy(line string, r rules.Rule, minSeverity rules.Severity, emit func(r rules.Rule, start, end int)) {
	if r.Severity < minSeverity || len(line) < 24 {
		return
	}
	for i := 0; i < len(line); {
		if !isHighEntropyChar(line[i]) {
			i++
			continue
		}
		start := i
		for i < len(line) && isHighEntropyChar(line[i]) {
			i++
		}
		end := i
		for pad := 0; pad < 2 && end < len(line) && line[end] == '='; pad++ {
			end++
		}
		if end-start < 24 {
			continue
		}
		secret := line[start:end]
		if r.Entropy > 0 && rules.Entropy(secret) < r.Entropy {
			continue
		}
		if r.RequireMix && !rules.HasLetterAndDigit(secret) {
			continue
		}
		if r.PlaceholderAware && rules.IsPlaceholder(secret) {
			continue
		}
		emit(r, start, end)
	}
}

// ScanData scans in-memory content. Binary content (a NUL byte) is skipped.
func ScanData(path string, data []byte, opts Options) []Finding {
	if len(data) == 0 || strings.IndexByte(string(data[:min(len(data), 8192)]), 0) >= 0 {
		return nil
	}
	rs := opts.Rules
	if rs == nil {
		rs = rules.All()
	}
	if opts.NoEntropy {
		rs = rules.FilterEntropy(rs)
	}
	var findings []Finding
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		scanLine(line, &findings, path, "", i+1, rs, opts.MinSeverity)
	}
	return findings
}

// ScanPaths scans files and directories. "-" reads from stdin.
func ScanPaths(paths []string, opts Options, stdin io.Reader) (Result, error) {
	if opts.Rules == nil {
		opts.Rules = rules.All()
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = 2 << 20
	}
	var res Result
	for _, p := range paths {
		if p == "-" {
			data, err := io.ReadAll(io.LimitReader(stdin, opts.MaxFileSize+1))
			if err != nil {
				return res, err
			}
			if int64(len(data)) > opts.MaxFileSize {
				res.FilesSkipped++
				continue
			}
			res.FilesScanned++
			res.BytesScanned += int64(len(data))
			res.Findings = append(res.Findings, ScanData("<stdin>", data, opts)...)
			continue
		}
		info, err := os.Lstat(p)
		if err != nil {
			return res, err
		}
		if !info.IsDir() {
			if err := scanOneFile(p, p, opts, &res); err != nil {
				return res, err
			}
			continue
		}
		if err := scanDir(p, opts, &res); err != nil {
			return res, err
		}
	}
	return res, nil
}

func scanOneFile(fullPath, displayPath string, opts Options, res *Result) error {
	info, err := os.Stat(fullPath)
	if err != nil {
		return err
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() > opts.MaxFileSize {
		res.FilesSkipped++
		return nil
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, opts.MaxFileSize+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > opts.MaxFileSize {
		res.FilesSkipped++
		return nil
	}
	if isBinary(data) {
		res.FilesSkipped++
		return nil
	}
	res.FilesScanned++
	res.BytesScanned += int64(len(data))
	res.Findings = append(res.Findings, ScanData(displayPath, data, opts)...)
	return nil
}

func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	for i := 0; i < limit; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func scanDir(root string, opts Options, res *Result) error {
	root = filepath.Clean(root)
	matchers := map[string]*ignore.Matcher{}
	addIgnoreFile := func(dir string) {
		ig := filepath.Join(dir, ".leakguardignore")
		if _, err := os.Stat(ig); err != nil {
			return
		}
		m, err := ignore.LoadFile(ig)
		if err == nil {
			rel, _ := filepath.Rel(root, dir)
			rel = filepath.ToSlash(rel)
			if rel == "." {
				rel = ""
			}
			matchers[rel] = m
		}
	}
	// If the scan root itself contains an ignore file, load it before walking.
	addIgnoreFile(root)

	isIgnored := func(rel string, isDir bool) bool {
		if rel == "." {
			return false
		}
		// Check every ancestor matcher, deepest first.
		dir := pathDir(rel)
		for {
			if m, ok := matchers[dir]; ok {
				sub := rel
				if dir != "" {
					sub = strings.TrimPrefix(rel, dir+"/")
				}
				if m.Match(sub, isDir) {
					return true
				}
			}
			if dir == "" {
				break
			}
			dir = pathDir(dir)
		}
		if opts.Matcher != nil && opts.Matcher.Match(rel, isDir) {
			return true
		}
		return false
	}

	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skipDirs[d.Name()] || isIgnored(rel, true) {
				return fs.SkipDir
			}
			// Load an ignore file inside this directory before its children.
			addIgnoreFile(p)
			return nil
		}
		if isIgnored(rel, false) {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.Name() == ".leakguardignore" {
			return nil
		}
		return scanOneFile(p, p, opts, res)
	})
}

func pathDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i < 0 {
		return ""
	}
	return p[:i]
}
