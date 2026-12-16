package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFindingContract(t *testing.T) {
	valid := Finding{
		ID:          "f-1",
		RuleID:      "SQL001",
		Title:       "SQL injection",
		Description: "User input concatenated into SQL",
		Severity:    SeverityHigh,
		Status:      StatusConfirmed,
		Confidence:  0.9,
		Location:    Location{File: "app.py", Line: 10},
		Evidence:    []Evidence{{Type: "code_line", Location: "app.py:10", Reason: "query concatenation", Confidence: 0.9}},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}

	valid.Status = StatusConfirmed
	valid.Evidence = nil
	if err := valid.Validate(); err == nil || !strings.Contains(err.Error(), "requires evidence") {
		t.Fatalf("confirmed finding without evidence should fail, got %v", err)
	}

	valid.Status = StatusNotRun
	valid.Evidence = nil
	if err := valid.Validate(); err != nil {
		t.Fatalf("not_run finding should be valid: %v", err)
	}

	valid.Severity = "urgent"
	if err := valid.Validate(); err == nil {
		t.Fatal("invalid severity should fail")
	}
}

func TestScanResultJSONSchema(t *testing.T) {
	result := ScanResult{Target: "app.py", Status: "completed", Findings: []Finding{}}
	data, err := result.MarshalJSONWithSchema()
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["schema_version"] != SchemaVersion {
		t.Fatalf("schema_version = %v", decoded["schema_version"])
	}
}
