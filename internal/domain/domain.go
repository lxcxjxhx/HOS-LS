// Package domain defines stable audit result contracts shared by the harness,
// tools, reports and MCP surfaces.
package domain

import (
	"encoding/json"
	"fmt"
	"strings"
)

const SchemaVersion = "1"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type FindingStatus string

const (
	StatusConfirmed       FindingStatus = "confirmed"
	StatusNeedsValidation FindingStatus = "needs_validation"
	StatusRejected        FindingStatus = "rejected"
	StatusNotRun          FindingStatus = "not_run"
)

type Location struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Column    int    `json:"column,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	EndColumn int    `json:"end_column,omitempty"`
}

type Evidence struct {
	Type       string  `json:"type"`
	Location   string  `json:"location"`
	Reason     string  `json:"reason"`
	Snippet    string  `json:"snippet,omitempty"`
	Source     string  `json:"source,omitempty"`
	Confidence float64 `json:"confidence,omitempty"`
}

type Finding struct {
	ID             string         `json:"id"`
	RuleID         string         `json:"rule_id"`
	Title          string         `json:"title"`
	Description    string         `json:"description"`
	Severity       Severity       `json:"severity"`
	Status         FindingStatus  `json:"status"`
	Confidence     float64        `json:"confidence"`
	Location       Location       `json:"location"`
	Evidence       []Evidence     `json:"evidence"`
	AttackPath     []string       `json:"attack_path,omitempty"`
	Impact         string         `json:"impact,omitempty"`
	Recommendation string         `json:"recommendation,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

type ScanResult struct {
	SchemaVersion string         `json:"schema_version"`
	Target        string         `json:"target"`
	Status        string         `json:"status"`
	Findings      []Finding      `json:"findings"`
	Summary       map[string]int `json:"summary,omitempty"`
	Coverage      map[string]any `json:"coverage,omitempty"`
	StartedAt     string         `json:"started_at,omitempty"`
	FinishedAt    string         `json:"finished_at,omitempty"`
	DurationMS    int64          `json:"duration_ms,omitempty"`
	Error         string         `json:"error,omitempty"`
}

func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func (s FindingStatus) Valid() bool {
	switch s {
	case StatusConfirmed, StatusNeedsValidation, StatusRejected, StatusNotRun:
		return true
	default:
		return false
	}
}

// Validate enforces the evidence contract before a finding can leave the harness.
func (f Finding) Validate() error {
	if strings.TrimSpace(f.RuleID) == "" {
		return fmt.Errorf("finding rule_id is required")
	}
	if strings.TrimSpace(f.Title) == "" {
		return fmt.Errorf("finding title is required")
	}
	if !f.Severity.Valid() {
		return fmt.Errorf("invalid severity %q", f.Severity)
	}
	if !f.Status.Valid() {
		return fmt.Errorf("invalid status %q", f.Status)
	}
	if f.Confidence < 0 || f.Confidence > 1 {
		return fmt.Errorf("confidence must be within [0,1], got %v", f.Confidence)
	}
	if f.Status == StatusConfirmed || f.Status == StatusNeedsValidation || f.Status == StatusRejected {
		if strings.TrimSpace(f.Location.File) == "" || f.Location.Line <= 0 {
			return fmt.Errorf("finding %s requires file and positive line", f.Title)
		}
	}
	if f.Status == StatusConfirmed && len(f.Evidence) == 0 {
		return fmt.Errorf("confirmed finding %s requires evidence", f.Title)
	}
	for i, evidence := range f.Evidence {
		if strings.TrimSpace(evidence.Reason) == "" {
			return fmt.Errorf("evidence[%d] requires reason", i)
		}
		if evidence.Confidence < 0 || evidence.Confidence > 1 {
			return fmt.Errorf("evidence[%d] confidence must be within [0,1]", i)
		}
	}
	return nil
}

func (r ScanResult) MarshalJSONWithSchema() ([]byte, error) {
	if r.SchemaVersion == "" {
		r.SchemaVersion = SchemaVersion
	}
	return json.Marshal(r)
}
