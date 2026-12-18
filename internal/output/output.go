// Package output renders findings as text, JSON or SARIF 2.1.0.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/auzzybuilds/leakguard/internal/rules"
	"github.com/auzzybuilds/leakguard/internal/scan"
)

// Version is reported in SARIF tool metadata.
const ToolVersion = "1.0.0"

type jsonReport struct {
	Version  string         `json:"version"`
	Findings []scan.Finding `json:"findings"`
	Summary  jsonSummary    `json:"summary"`
}

type jsonSummary struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
}

// Summarize counts findings by severity.
func Summarize(findings []scan.Finding) map[string]int {
	out := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, f := range findings {
		out[f.Severity]++
	}
	return out
}

// Write renders the result in the requested format. Supported formats are
// "text", "json" and "sarif".
func Write(format string, w io.Writer, res scan.Result) error {
	switch format {
	case "text", "":
		return writeText(w, res.Findings)
	case "json":
		return writeJSON(w, res.Findings)
	case "sarif":
		return writeSARIF(w, res.Findings)
	default:
		return fmt.Errorf("unknown format %q (want text, json or sarif)", format)
	}
}

func writeText(w io.Writer, findings []scan.Finding) error {
	for _, f := range findings {
		line := fmt.Sprintf("%s:%d:%d  %-8s  %-28s  %s", f.Path, f.Line, f.Column, strings.ToUpper(f.Severity), f.RuleID, f.Redacted)
		if f.Commit != "" {
			short := f.Commit
			if len(short) > 8 {
				short = short[:8]
			}
			line += "  commit=" + short
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(w io.Writer, findings []scan.Finding) error {
	if findings == nil {
		findings = []scan.Finding{}
	}
	report := jsonReport{
		Version:  "1",
		Findings: findings,
		Summary: jsonSummary{
			Total:      len(findings),
			BySeverity: Summarize(findings),
		},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifMessage `json:"shortDescription"`
	FullDescription  sarifMessage `json:"fullDescription"`
	DefaultConfig    sarifConfig  `json:"defaultConfiguration"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]string `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func writeSARIF(w io.Writer, findings []scan.Finding) error {
	all := rules.All()
	ruleList := make([]sarifRule, 0, len(all))
	for _, r := range all {
		level := sarifLevel(r.Severity.String())
		ruleList = append(ruleList, sarifRule{
			ID:               r.ID,
			Name:             r.ID,
			ShortDescription: sarifMessage{Text: r.Description},
			FullDescription:  sarifMessage{Text: r.Description + " (" + r.Severity.String() + " severity). The matched value is redacted."},
			DefaultConfig:    sarifConfig{Level: level},
		})
	}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		results = append(results, sarifResult{
			RuleID: f.RuleID,
			Level:  sarifLevel(f.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("%s found in %s at line %d (redacted: %s)",
				f.Description, f.Path, f.Line, f.Redacted)},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: f.Path},
					Region:           sarifRegion{StartLine: f.Line, StartColumn: f.Column},
				},
			}},
			PartialFingerprints: map[string]string{"leakguard/v1": f.Fingerprint},
		})
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "leakguard",
				Version:        ToolVersion,
				InformationURI: "https://github.com/auzzybuilds/leakguard",
				Rules:          ruleList,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
