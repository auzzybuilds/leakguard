package scan

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/verkstaddev/leakguard/internal/rules"
)

// GitOptions controls a git history scan.
type GitOptions struct {
	Dir         string
	All         bool
	Since       string
	Rules       []rules.Rule
	NoEntropy   bool
	MinSeverity rules.Severity
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// ScanGit scans added lines in git history. It shells out to the git binary
// so it works with any repository without reimplementing packfile parsing.
func ScanGit(opts GitOptions) (Result, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	rs := opts.Rules
	if rs == nil {
		rs = rules.All()
	}
	if opts.NoEntropy {
		rs = rules.FilterEntropy(rs)
	}
	args := []string{"-C", opts.Dir, "log", "-p", "--no-color", "--unified=0", "--format=__LEAKGUARD_COMMIT__%H"}
	if opts.All {
		args = append(args, "--all")
	}
	if opts.Since != "" {
		args = append(args, "--since="+opts.Since)
	}
	args = append(args, "HEAD")
	if opts.All {
		// --all already selects every ref; HEAD as a revision would limit the
		// walk, so drop it.
		args = args[:len(args)-1]
	}
	cmd := exec.Command("git", args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return Result{}, fmt.Errorf("git log failed: %s", msg)
	}

	var res Result
	var findings []Finding
	commit := ""
	file := ""
	nextLine := 0
	seenCommits := map[string]bool{}

	lines := strings.Split(out.String(), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "__LEAKGUARD_COMMIT__") {
			sha := strings.TrimPrefix(line, "__LEAKGUARD_COMMIT__")
			sha = strings.TrimSpace(sha)
			commit = sha
			if sha != "" && !seenCommits[sha] {
				seenCommits[sha] = true
				res.CommitsScanned++
			}
			file = ""
			nextLine = 0
			continue
		}
		if strings.HasPrefix(line, "diff --git ") {
			file = ""
			nextLine = 0
			continue
		}
		if strings.HasPrefix(line, "+++ ") {
			rest := strings.TrimPrefix(line, "+++ ")
			if rest == "/dev/null" {
				file = ""
				continue
			}
			rest = strings.TrimPrefix(rest, "b/")
			rest = strings.Trim(rest, `"`)
			file = rest
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			m := hunkRe.FindStringSubmatch(line)
			if m != nil {
				n, _ := strconv.Atoi(m[1])
				nextLine = n
			}
			continue
		}
		if file == "" || commit == "" {
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			content := line[1:]
			if nextLine == 0 {
				nextLine = 1
			}
			scanLine(content, &findings, file, commit, nextLine, rs, opts.MinSeverity)
			nextLine++
			continue
		}
		if strings.HasPrefix(line, " ") {
			nextLine++
		}
	}
	res.Findings = findings
	return res, nil
}

// ErrNoFindings is used by the CLI to signal exit code 0.
var ErrNoFindings = errors.New("no findings")
