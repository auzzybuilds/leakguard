package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Auzzy", "GIT_AUTHOR_EMAIL=auzzybuilds@gmail.com",
		"GIT_COMMITTER_NAME=Auzzy", "GIT_COMMITTER_EMAIL=auzzybuilds@gmail.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main")
	gitRun(t, dir, "config", "user.name", "Auzzy")
	gitRun(t, dir, "config", "user.email", "auzzybuilds@gmail.com")
	return dir
}

func TestScanGitFindsSecretInHistoryAfterRemoval(t *testing.T) {
	dir := initRepo(t)
	tok := fakeGitHubToken()
	if err := os.WriteFile(filepath.Join(dir, "config.go"), []byte("package x\n\nvar token = \""+tok+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "config.go")
	gitRun(t, dir, "commit", "-q", "-m", "feat: add config")
	if err := os.WriteFile(filepath.Join(dir, "config.go"), []byte("package x\n\n// cleaned up\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "config.go")
	gitRun(t, dir, "commit", "-q", "-m", "fix: remove token")

	res, err := ScanGit(GitOptions{Dir: dir, Rules: DefaultOptions().Rules})
	if err != nil {
		t.Fatal(err)
	}
	if res.CommitsScanned != 2 {
		t.Errorf("CommitsScanned = %d, want 2", res.CommitsScanned)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding in history, got %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.RuleID != "github-token" || f.Path != "config.go" || f.Line != 3 || f.Commit == "" || len(f.Commit) != 40 {
		t.Errorf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Redacted, "***") {
		t.Errorf("finding not redacted: %+v", f)
	}
}

func TestScanGitAllFindsSecretOnOtherBranch(t *testing.T) {
	dir := initRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "README.md")
	gitRun(t, dir, "commit", "-q", "-m", "docs: readme")

	gitRun(t, dir, "checkout", "-q", "-b", "feature")
	tok := fakeGitHubToken()
	if err := os.WriteFile(filepath.Join(dir, "feature.go"), []byte("package x\nvar k = \""+tok+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "feature.go")
	gitRun(t, dir, "commit", "-q", "-m", "feat: feature")
	gitRun(t, dir, "checkout", "-q", "main")

	mainRes, err := ScanGit(GitOptions{Dir: dir, Rules: DefaultOptions().Rules})
	if err != nil {
		t.Fatal(err)
	}
	if len(mainRes.Findings) != 0 {
		t.Errorf("expected no findings on main, got %+v", mainRes.Findings)
	}
	allRes, err := ScanGit(GitOptions{Dir: dir, All: true, Rules: DefaultOptions().Rules})
	if err != nil {
		t.Fatal(err)
	}
	if len(allRes.Findings) != 1 {
		t.Fatalf("expected 1 finding with --all, got %+v", allRes.Findings)
	}
}

func TestScanGitCleanRepo(t *testing.T) {
	dir := initRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "main.go")
	gitRun(t, dir, "commit", "-q", "-m", "chore: init")
	res, err := ScanGit(GitOptions{Dir: dir, Rules: DefaultOptions().Rules})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 || res.CommitsScanned != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestScanGitNotARepo(t *testing.T) {
	_, err := ScanGit(GitOptions{Dir: t.TempDir(), Rules: DefaultOptions().Rules})
	if err == nil {
		t.Fatal("expected error outside a git repository")
	}
}
