// Package ignore implements the simple glob-based .leakguardignore format.
package ignore

import (
	"bufio"
	"os"
	"path"
	"regexp"
	"strings"
)

// Rule is one compiled ignore pattern.
type Rule struct {
	re      *regexp.Regexp
	dirOnly bool
	negate  bool
}

// Matcher holds a set of patterns. Patterns are evaluated in order and the
// last matching pattern wins, like .gitignore.
type Matcher struct {
	rules []Rule
}

// New compiles patterns. Blank lines and lines starting with # are ignored.
func New(patterns []string) (*Matcher, error) {
	m := &Matcher{}
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		negate := false
		if strings.HasPrefix(p, "!") {
			negate = true
			p = strings.TrimPrefix(p, "!")
		}
		dirOnly := strings.HasSuffix(p, "/")
		p = strings.TrimSuffix(p, "/")
		p = strings.TrimPrefix(p, "./")
		if p == "" {
			continue
		}
		re, err := globToRegexp(p, dirOnly)
		if err != nil {
			return nil, err
		}
		m.rules = append(m.rules, Rule{re: re, dirOnly: dirOnly, negate: negate})
	}
	return m, nil
}

// LoadFile reads patterns from a .leakguardignore file.
func LoadFile(name string) (*Matcher, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		patterns = append(patterns, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return New(patterns)
}

// Match reports whether relPath (slash-separated, relative to the scan root)
// is ignored. isDir tells whether the path is a directory.
func (m *Matcher) Match(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	relPath = strings.TrimPrefix(path.Clean(relPath), "./")
	if relPath == "." {
		return false
	}
	ignored := false
	for _, r := range m.rules {
		matched := r.re.MatchString(relPath)
		if !matched && !(r.dirOnly && isDir) {
			// A pattern that matches a parent directory ignores everything
			// below it, like .gitignore.
			matched = m.matchParent(r, relPath)
		}
		if !matched {
			continue
		}
		ignored = !r.negate
	}
	return ignored
}

func (m *Matcher) matchParent(r Rule, relPath string) bool {
	parts := strings.Split(relPath, "/")
	for i := 1; i < len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		if r.re.MatchString(prefix) {
			return true
		}
	}
	return false
}

// globToRegexp converts a gitignore-style glob into an anchored regexp.
// Supported: *, **, ?, character classes, leading slash, and patterns
// without a slash match at any depth.
func globToRegexp(glob string, dirOnly bool) (*regexp.Regexp, error) {
	anchored := strings.HasPrefix(glob, "/")
	glob = strings.TrimPrefix(glob, "/")
	hasSlash := strings.Contains(glob, "/")

	var b strings.Builder
	b.WriteString("^")
	if !anchored && !hasSlash {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch c {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				// consume all consecutive stars
				for i+1 < len(glob) && glob[i+1] == '*' {
					i++
				}
				if i+1 < len(glob) && glob[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(glob[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := glob[i+1 : i+1+end]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + class + "]")
			i += end + 1
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '\\':
			b.WriteString(`\` + string(c))
		default:
			b.WriteByte(c)
		}
	}
	if dirOnly {
		b.WriteString("(?:/.*)?$")
	} else {
		b.WriteString("$")
	}
	return regexp.Compile(b.String())
}
