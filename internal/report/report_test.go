package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

func sampleResult() domain.ScanResult {
	return domain.ScanResult{
		SchemaVersion: domain.SchemaVersion,
		Target:        "app.py",
		Status:        "completed",
		Findings: []domain.Finding{{
			ID:          "f-hos004-1",
			RuleID:      "HOS004",
			Title:       "Hardcoded credentials",
			Description: "Hardcoded credential literal",
			Severity:    domain.SeverityHigh,
			Status:      domain.StatusConfirmed,
			Confidence:  0.85,
			Location:    domain.Location{File: "app.py", Line: 1},
			Evidence: []domain.Evidence{{
				Type: "code_line", Location: "app.py:1", Reason: "Hardcoded credential literal",
				Snippet: "password = \"secret\"", Source: "builtin_rule", Confidence: 0.85,
			}},
		}},
		Summary: map[string]int{"total": 1, "high": 1, "confirmed": 1},
	}
}

func TestJSONAndFormatNormalization(t *testing.T) {
	data, err := Generate(sampleResult(), "json")
	if err != nil {
		t.Fatal(err)
	}
	var decoded domain.ScanResult
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != "1" || len(decoded.Findings) != 1 {
		t.Fatalf("unexpected JSON: %+v", decoded)
	}
	if format, err := NormalizeFormat("MD"); err != nil || format != "markdown" {
		t.Fatalf("normalize md: %q %v", format, err)
	}
	if _, err := NormalizeFormat("html"); err == nil {
		t.Fatal("html should not be accepted in P2")
	}
}

func TestSARIFAndMarkdown(t *testing.T) {
	sarifData, err := Generate(sampleResult(), "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifData, &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}
	runs := sarif["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 1 || results[0].(map[string]any)["ruleId"] != "HOS004" {
		t.Fatalf("unexpected SARIF results: %+v", results)
	}

	md, err := Generate(sampleResult(), "markdown")
	if err != nil {
		t.Fatal(err)
	}
	text := string(md)
	for _, want := range []string{"HOS-LS Scan Report", "Hardcoded credentials", "app.py:1", "HOS004"} {
		if !strings.Contains(text, want) {
			t.Fatalf("markdown missing %q:\n%s", want, text)
		}
	}
}
