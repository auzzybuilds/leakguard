// Command leakguard finds secrets in source files and git history.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/auzzybuilds/leakguard/internal/baseline"
	"github.com/auzzybuilds/leakguard/internal/output"
	"github.com/auzzybuilds/leakguard/internal/rules"
	"github.com/auzzybuilds/leakguard/internal/scan"
)

// version is overridden at release build time with -ldflags.
var version = "1.0.0"

const usageText = `leakguard finds secrets in source files and git history.

Usage:
  leakguard scan [paths...] [flags]   scan files and directories (default: .)
  leakguard git [flags]               scan added lines in git history
  leakguard baseline [paths...]       write a baseline of current findings
  leakguard rules                     list built-in detection rules
  leakguard version                   print the version

Run "leakguard <command> -h" for command flags.
`

type commonFlags struct {
	format      string
	outFile     string
	baseline    string
	minSeverity string
	noEntropy   bool
	maxFileSize int64
}

func addCommon(fs *flag.FlagSet, c *commonFlags, withScanFlags bool) {
	fs.StringVar(&c.format, "format", "text", "output format: text, json or sarif")
	fs.StringVar(&c.outFile, "output", "", "write results to this file instead of stdout")
	fs.StringVar(&c.baseline, "baseline", "", "baseline JSON file; findings in it are skipped")
	fs.StringVar(&c.minSeverity, "min-severity", "low", "minimum severity: low, medium, high or critical")
	fs.BoolVar(&c.noEntropy, "no-entropy", false, "disable entropy-gated rules")
	if withScanFlags {
		fs.Int64Var(&c.maxFileSize, "max-file-size", 2<<20, "skip files larger than this many bytes")
	}
}

// parseWithPositionals lets flags appear before or after positional paths,
// which the standard flag package does not do on its own.
func parseWithPositionals(fs *flag.FlagSet, args []string, boolFlags map[string]bool) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") || boolFlags[name] {
				continue
			}
			if i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(append(flags, pos...)); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func validFormat(f string) bool {
	return f == "text" || f == "json" || f == "sarif"
}

func fatalUsage(stderr io.Writer, code int, format string, args ...any) int {
	fmt.Fprintf(stderr, "leakguard: "+format+"\n", args...)
	return code
}

func writeResult(c *commonFlags, stdout io.Writer, res scan.Result) error {
	var buf bytes.Buffer
	if err := output.Write(c.format, &buf, res); err != nil {
		return err
	}
	if c.outFile != "" {
		return os.WriteFile(c.outFile, buf.Bytes(), 0o644)
	}
	_, err := stdout.Write(buf.Bytes())
	return err
}

func printSummary(stderr io.Writer, res scan.Result, extra string) {
	counts := output.Summarize(res.Findings)
	if extra != "" {
		extra = " " + extra
	}
	fmt.Fprintf(stderr, "leakguard: %d files scanned (%d bytes), %d skipped%s; %d findings (critical %d, high %d, medium %d, low %d)\n",
		res.FilesScanned, res.BytesScanned, res.FilesSkipped, extra, len(res.Findings),
		counts["critical"], counts["high"], counts["medium"], counts["low"])
}

func run(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr, stdin)
	case "baseline":
		return runBaseline(args[1:], stdout, stderr, stdin)
	case "git":
		return runGit(args[1:], stdout, stderr)
	case "rules":
		return runRules(stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "leakguard %s\n", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		return fatalUsage(stderr, 2, "unknown command %q\n\n%s", args[0], usageText)
	}
}

func runScan(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c commonFlags
	addCommon(fs, &c, true)
	paths, err := parseWithPositionals(fs, args, map[string]bool{"no-entropy": true})
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	if !validFormat(c.format) {
		return fatalUsage(stderr, 2, "invalid format %q (want text, json or sarif)", c.format)
	}
	sev, ok := rules.ParseSeverity(c.minSeverity)
	if !ok {
		return fatalUsage(stderr, 2, "invalid min-severity %q", c.minSeverity)
	}
	opts := scan.DefaultOptions()
	opts.MaxFileSize = c.maxFileSize
	opts.NoEntropy = c.noEntropy
	opts.MinSeverity = sev
	res, err := scan.ScanPaths(paths, opts, stdin)
	if err != nil {
		return fatalUsage(stderr, 2, "%v", err)
	}
	if c.baseline != "" {
		base, err := baseline.Load(c.baseline)
		if err != nil {
			return fatalUsage(stderr, 2, "load baseline: %v", err)
		}
		res.Findings = baseline.Filter(res.Findings, base)
	}
	if err := writeResult(&c, stdout, res); err != nil {
		return fatalUsage(stderr, 2, "%v", err)
	}
	printSummary(stderr, res, "")
	if len(res.Findings) > 0 {
		return 1
	}
	return 0
}

func runBaseline(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c commonFlags
	addCommon(fs, &c, true)
	paths, err := parseWithPositionals(fs, args, map[string]bool{"no-entropy": true})
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	sev, ok := rules.ParseSeverity(c.minSeverity)
	if !ok {
		return fatalUsage(stderr, 2, "invalid min-severity %q", c.minSeverity)
	}
	opts := scan.DefaultOptions()
	opts.MaxFileSize = c.maxFileSize
	opts.NoEntropy = c.noEntropy
	opts.MinSeverity = sev
	res, err := scan.ScanPaths(paths, opts, stdin)
	if err != nil {
		return fatalUsage(stderr, 2, "%v", err)
	}
	f := baseline.Build(res.Findings)
	if c.outFile == "" || c.outFile == "-" {
		if err := writeJSONBaseline(stdout, f); err != nil {
			return fatalUsage(stderr, 2, "%v", err)
		}
	} else if err := baseline.Save(c.outFile, f); err != nil {
		return fatalUsage(stderr, 2, "%v", err)
	}
	fmt.Fprintf(stderr, "leakguard: baseline contains %d fingerprint(s)\n", len(f.Fingerprints))
	return 0
}

func writeJSONBaseline(w io.Writer, f baseline.File) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func runGit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("git", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c commonFlags
	addCommon(fs, &c, false)
	var all bool
	var since string
	fs.BoolVar(&all, "all", false, "scan all refs, not only the current branch")
	fs.StringVar(&since, "since", "", "limit history to commits after this date (git --since syntax)")
	if _, err := parseWithPositionals(fs, args, map[string]bool{"no-entropy": true, "all": true}); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !validFormat(c.format) {
		return fatalUsage(stderr, 2, "invalid format %q (want text, json or sarif)", c.format)
	}
	sev, ok := rules.ParseSeverity(c.minSeverity)
	if !ok {
		return fatalUsage(stderr, 2, "invalid min-severity %q", c.minSeverity)
	}
	res, err := scan.ScanGit(scan.GitOptions{
		Dir:         ".",
		All:         all,
		Since:       since,
		NoEntropy:   c.noEntropy,
		MinSeverity: sev,
	})
	if err != nil {
		return fatalUsage(stderr, 2, "%v", err)
	}
	if c.baseline != "" {
		base, err := baseline.Load(c.baseline)
		if err != nil {
			return fatalUsage(stderr, 2, "load baseline: %v", err)
		}
		res.Findings = baseline.Filter(res.Findings, base)
	}
	if err := writeResult(&c, stdout, res); err != nil {
		return fatalUsage(stderr, 2, "%v", err)
	}
	printSummary(stderr, res, fmt.Sprintf("(%d commits)", res.CommitsScanned))
	if len(res.Findings) > 0 {
		return 1
	}
	return 0
}

func runRules(stdout, stderr io.Writer) int {
	fmt.Fprintf(stdout, "%-30s %-9s %s\n", "ID", "SEVERITY", "DESCRIPTION")
	for _, r := range rules.All() {
		fmt.Fprintf(stdout, "%-30s %-9s %s\n", r.ID, r.Severity.String(), r.Description)
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin))
}
