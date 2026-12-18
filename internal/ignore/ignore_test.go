package ignore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatcherBasicPatterns(t *testing.T) {
	m, err := New([]string{
		"*.log",
		"secrets/",
		"/build",
		"docs/**/*.tmp",
		"!keep.log",
		"",
		"# comment",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path  string
		isDir bool
		want  bool
	}{
		{"app.log", false, true},
		{"sub/app.log", false, true},
		{"keep.log", false, false},
		{"secrets", true, true},
		{"secrets/key.txt", false, true},
		{"nested/secrets/key.txt", false, true},
		{"build", true, true},
		{"build/out.bin", false, true},
		{"src/build", false, false},
		{"docs/a/b/x.tmp", false, true},
		{"docs/x.tmp", false, true},
		{"src/main.go", false, false},
	}
	for _, c := range cases {
		if got := m.Match(c.path, c.isDir); got != c.want {
			t.Errorf("Match(%q, dir=%v) = %v, want %v", c.path, c.isDir, got, c.want)
		}
	}
}

func TestMatcherNil(t *testing.T) {
	var m *Matcher
	if m.Match("x", false) {
		t.Fatal("nil matcher matched")
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".leakguardignore")
	if err := os.WriteFile(p, []byte("*.pem\nfixtures/\n# comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Match("key.pem", false) {
		t.Error("expected *.pem to match")
	}
	if !m.Match("fixtures/a.txt", false) {
		t.Error("expected fixtures/ contents to match")
	}
	if m.Match("main.go", false) {
		t.Error("did not expect main.go to match")
	}
}

func TestGlobQuestionAndClasses(t *testing.T) {
	m, err := New([]string{"file?.txt", "data[0-9].csv"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Match("file1.txt", false) || m.Match("file12.txt", false) {
		t.Error("? pattern behaved unexpectedly")
	}
	if !m.Match("data3.csv", false) || m.Match("datax.csv", false) {
		t.Error("character class behaved unexpectedly")
	}
}
