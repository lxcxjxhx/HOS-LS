// Package report renders ScanResult as JSON, SARIF 2.1.0 or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/version"
)

func NormalizeFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		return "json", nil
	case "sarif":
		return "sarif", nil
	case "markdown", "md":
		return "markdown", nil
	default:
		return "", fmt.Errorf("unsupported report format %q (expected json, sarif or markdown)", format)
	}
}

func Generate(result domain.ScanResult, format string) ([]byte, error) {
	normalized, err := NormalizeFormat(format)
	if err != nil {
		return nil, err
	}
	if result.SchemaVersion == "" {
		result.SchemaVersion = domain.SchemaVersion
	}
	if result.Findings == nil {
		result.Findings = []domain.Finding{}
	}
	switch normalized {
	case "json":
		return json.MarshalIndent(result, "", "  ")
	case "sarif":
		return json.MarshalIndent(buildSARIF(result), "", "  ")
	case "markdown":
		return []byte(renderMarkdown(result)), nil
	default:
		return nil, fmt.Errorf("unsupported report format %q", format)
	}
}

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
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
	Name           string               `json:"name"`
	Version        string               `json:"version"`
	InformationURI string               `json:"informationUri,omitempty"`
	Rules          []sarifReportingRule `json:"rules,omitempty"`
}
type sarifReportingRule struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ShortDescription text   `json:"shortDescription"`
}
type text struct {
	Text string `json:"text"`
}
type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    text            `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}
type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}
type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region,omitempty"`
}
type sarifArtifactLocation struct {
	URI string `json:"uri"`
}
type sarifRegion struct {
	StartLine   int           `json:"startLine,omitempty"`
	StartColumn int           `json:"startColumn,omitempty"`
	Snippet     *sarifSnippet `json:"snippet,omitempty"`
}
type sarifSnippet struct {
	Text string `json:"text"`
}

func buildSARIF(result domain.ScanResult) sarifLog {
	rules := make([]sarifReportingRule, 0)
	seenRules := make(map[string]bool)
	results := make([]sarifResult, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if !seenRules[finding.RuleID] {
			seenRules[finding.RuleID] = true
			rules = append(rules, sarifReportingRule{
				ID:               finding.RuleID,
				Name:             finding.Title,
				ShortDescription: text{Text: finding.Description},
			})
		}
		level := "note"
		switch finding.Severity {
		case domain.SeverityCritical, domain.SeverityHigh:
			level = "error"
		case domain.SeverityMedium:
			level = "warning"
		}
		message := finding.Title
		if finding.Description != "" {
			message += ": " + finding.Description
		}
		location := sarifLocation{PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: strings.ReplaceAll(finding.Location.File, "\\", "/")},
			Region:           sarifRegion{StartLine: maxInt(1, finding.Location.Line), StartColumn: maxInt(1, finding.Location.Column)},
		}}
		if len(finding.Evidence) > 0 && finding.Evidence[0].Snippet != "" {
			location.PhysicalLocation.Region.Snippet = &sarifSnippet{Text: finding.Evidence[0].Snippet}
		}
		results = append(results, sarifResult{
			RuleID:    finding.RuleID,
			Level:     level,
			Message:   text{Text: message},
			Locations: []sarifLocation{location},
			Properties: map[string]any{
				"status":     string(finding.Status),
				"confidence": finding.Confidence,
			},
		})
	}
	return sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "hos-ls", Version: version.Version, Rules: rules}},
			Results: results,
		}},
	}
}

func renderMarkdown(result domain.ScanResult) string {
	var b strings.Builder
	fmt.Fprintln(&b, "# HOS-LS Scan Report")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "- Schema: `%s`\n- Target: `%s`\n- Status: `%s`\n- Findings: %d\n\n",
		result.SchemaVersion, result.Target, result.Status, len(result.Findings))
	if len(result.Findings) == 0 {
		fmt.Fprintln(&b, "No findings.")
		return b.String()
	}
	fmt.Fprintln(&b, "| Severity | Status | Location | Rule | Title | Description |")
	fmt.Fprintln(&b, "| --- | --- | --- | --- | --- | --- |")
	for _, finding := range result.Findings {
		location := fmt.Sprintf("%s:%d", finding.Location.File, finding.Location.Line)
		fmt.Fprintf(&b, "| %s | %s | `%s` | %s | %s | %s |\n",
			finding.Severity, finding.Status, escapeCell(location), finding.RuleID,
			escapeCell(finding.Title), escapeCell(finding.Description))
	}
	b.WriteString("\n## Evidence\n")
	for _, finding := range result.Findings {
		fmt.Fprintf(&b, "\n### %s — %s\n\n", finding.RuleID, finding.Title)
		fmt.Fprintf(&b, "- Location: `%s:%d`\n- Status: `%s`\n- Confidence: %.2f\n",
			finding.Location.File, finding.Location.Line, finding.Status, finding.Confidence)
		if finding.Recommendation != "" {
			fmt.Fprintf(&b, "- Recommendation: %s\n", finding.Recommendation)
		}
		for _, evidence := range finding.Evidence {
			fmt.Fprintf(&b, "- Evidence (%s): %s", evidence.Type, evidence.Reason)
			if evidence.Snippet != "" {
				fmt.Fprintf(&b, " — `%s`", strings.ReplaceAll(evidence.Snippet, "`", "'"))
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func escapeCell(value string) string {
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
