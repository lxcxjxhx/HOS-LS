// Package sast adapts external SAST tools (Semgrep, Bandit, CodeQL) behind a
// small command runner that can be replaced in tests.
package sast

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

const (
	StatusCompleted = "completed"
	StatusNotRun    = "not_run"
	StatusToolError = "tool_error"
	ToolSemgrep     = "semgrep"
	ToolBandit      = "bandit"
	ToolCodeQL      = "codeql"
)

type Result struct {
	Tool     string           `json:"tool"`
	Status   string           `json:"status"`
	Findings []domain.Finding `json:"findings"`
	Error    string           `json:"error,omitempty"`
	ExitCode int              `json:"exit_code,omitempty"`
}

type CommandFunc func(ctx context.Context, name string, args []string, dir string) (stdout []byte, stderr []byte, exitCode int, err error)

type Adapter struct {
	LookPath   func(string) (string, error)
	RunCommand CommandFunc
}

func NewAdapter() *Adapter {
	return &Adapter{LookPath: exec.LookPath, RunCommand: execCommand}
}

func execCommand(ctx context.Context, name string, args []string, dir string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), stderr.Bytes(), 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode(), nil
	}
	return stdout.Bytes(), stderr.Bytes(), 1, err
}

func (a *Adapter) Run(ctx context.Context, tool, target string) Result {
	tool = strings.ToLower(strings.TrimSpace(tool))
	result := Result{Tool: tool, Status: StatusToolError, Findings: []domain.Finding{}}
	switch tool {
	case ToolSemgrep, ToolBandit, ToolCodeQL:
	default:
		result.Error = fmt.Sprintf("unsupported SAST tool %q", tool)
		return result
	}
	if a == nil {
		a = NewAdapter()
	}
	if a.LookPath == nil {
		a.LookPath = exec.LookPath
	}
	if a.RunCommand == nil {
		a.RunCommand = execCommand
	}
	bin, err := a.LookPath(tool)
	if err != nil {
		result.Status = StatusNotRun
		result.Error = fmt.Sprintf("%s binary not found", tool)
		return result
	}
	if strings.TrimSpace(target) == "" {
		result.Error = "target is required"
		return result
	}
	var stdout, stderr []byte
	var exitCode int
	switch tool {
	case ToolSemgrep:
		stdout, stderr, exitCode, err = a.RunCommand(ctx, bin, []string{"--sarif", "--quiet", "--config", "auto", target}, "")
	case ToolBandit:
		stdout, stderr, exitCode, err = a.RunCommand(ctx, bin, []string{"-r", target, "-f", "json", "-q"}, "")
	case ToolCodeQL:
		stdout, stderr, exitCode, err = a.runCodeQL(ctx, bin, target)
	}
	if ctx.Err() != nil {
		result.Error = ctx.Err().Error()
		return result
	}
	if err != nil {
		result.Error = err.Error()
		result.ExitCode = exitCode
		return result
	}
	result.ExitCode = exitCode
	var findings []domain.Finding
	switch tool {
	case ToolSemgrep, ToolCodeQL:
		findings, err = parseSARIF(stdout, tool)
	case ToolBandit:
		findings, err = parseBandit(stdout)
	}
	if err != nil {
		result.Error = err.Error() + summarizeStderr(stderr)
		return result
	}
	result.Status = StatusCompleted
	result.Findings = findings
	return result
}

func (a *Adapter) runCodeQL(ctx context.Context, bin, database string) ([]byte, []byte, int, error) {
	tmp, err := os.CreateTemp("", "hos-ls-codeql-*.sarif")
	if err != nil {
		return nil, nil, 1, err
	}
	tmpName := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, nil, 1, err
	}
	defer os.Remove(tmpName)
	args := []string{"database", "analyze", database, "--format=sarif-latest", "--output=" + tmpName, "--quiet"}
	stdout, stderr, exitCode, err := a.RunCommand(ctx, bin, args, "")
	if err != nil {
		return stdout, stderr, exitCode, err
	}
	data, readErr := os.ReadFile(tmpName)
	if readErr != nil {
		return stdout, stderr, exitCode, fmt.Errorf("codeql did not produce SARIF output: %w", readErr)
	}
	return data, stderr, exitCode, nil
}

func summarizeStderr(stderr []byte) string {
	text := strings.TrimSpace(string(stderr))
	if text == "" {
		return ""
	}
	if len(text) > 400 {
		text = text[:400]
	}
	return ": " + text
}

type sarifLog struct {
	Runs []struct {
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine   int `json:"startLine"`
						StartColumn int `json:"startColumn"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func parseSARIF(data []byte, tool string) ([]domain.Finding, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%s produced empty SARIF", tool)
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, fmt.Errorf("parse %s SARIF: %w", tool, err)
	}
	if log.Runs == nil {
		return nil, fmt.Errorf("%s output is not SARIF (missing runs)", tool)
	}
	findings := make([]domain.Finding, 0)
	for _, run := range log.Runs {
		for _, item := range run.Results {
			if len(item.Locations) == 0 {
				continue
			}
			physical := item.Locations[0].PhysicalLocation
			file := strings.TrimPrefix(physical.ArtifactLocation.URI, "file://")
			file = strings.ReplaceAll(file, "\\", "/")
			line := physical.Region.StartLine
			if file == "" || line <= 0 {
				continue
			}
			ruleID := strings.TrimSpace(item.RuleID)
			if ruleID == "" {
				ruleID = "unknown"
			}
			severity := domain.SeverityMedium
			switch strings.ToLower(item.Level) {
			case "error":
				severity = domain.SeverityHigh
			case "warning":
				severity = domain.SeverityMedium
			case "note", "none":
				severity = domain.SeverityLow
			}
			message := strings.TrimSpace(item.Message.Text)
			if message == "" {
				message = ruleID
			}
			finding := externalFinding(tool, ruleID, file, line, physical.Region.StartColumn, severity, 0.7, message, message)
			if finding.Validate() == nil {
				findings = append(findings, finding)
			}
		}
	}
	return findings, nil
}

type banditReport struct {
	Results []struct {
		Filename      string `json:"filename"`
		LineNumber    int    `json:"line_number"`
		TestID        string `json:"test_id"`
		IssueSeverity string `json:"issue_severity"`
		IssueConfid   string `json:"issue_confidence"`
		IssueText     string `json:"issue_text"`
		Code          string `json:"code"`
	} `json:"results"`
}

func parseBandit(data []byte) ([]domain.Finding, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("bandit produced empty output")
	}
	var report banditReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse bandit JSON: %w", err)
	}
	if report.Results == nil {
		return nil, fmt.Errorf("bandit output missing results array")
	}
	findings := make([]domain.Finding, 0, len(report.Results))
	for _, item := range report.Results {
		if strings.TrimSpace(item.Filename) == "" || item.LineNumber <= 0 {
			continue
		}
		severity := domain.SeverityMedium
		switch strings.ToUpper(item.IssueSeverity) {
		case "HIGH":
			severity = domain.SeverityHigh
		case "MEDIUM":
			severity = domain.SeverityMedium
		case "LOW":
			severity = domain.SeverityLow
		}
		confidence := 0.7
		switch strings.ToUpper(item.IssueConfid) {
		case "HIGH":
			confidence = 0.9
		case "MEDIUM":
			confidence = 0.7
		case "LOW":
			confidence = 0.5
		}
		message := strings.TrimSpace(item.IssueText)
		if message == "" {
			message = item.TestID
		}
		file := strings.ReplaceAll(item.Filename, "\\", "/")
		finding := externalFinding(ToolBandit, item.TestID, file, item.LineNumber, 0, severity, confidence, message, strings.TrimSpace(item.Code))
		if finding.Validate() == nil {
			findings = append(findings, finding)
		}
	}
	return findings, nil
}

func externalFinding(tool, ruleID, file string, line, column int, severity domain.Severity, confidence float64, title, reason string) domain.Finding {
	sum := sha1.Sum([]byte(fmt.Sprintf("%s|%s|%s|%d|%s", tool, ruleID, file, line, reason)))
	return domain.Finding{
		ID:          fmt.Sprintf("f-%s-%s", tool, hex.EncodeToString(sum[:4])),
		RuleID:      tool + ":" + ruleID,
		Title:       title,
		Description: reason,
		Severity:    severity,
		Status:      domain.StatusNeedsValidation,
		Confidence:  confidence,
		Location:    domain.Location{File: file, Line: line, Column: column},
		Evidence: []domain.Evidence{{
			Type: "sast_result", Location: fmt.Sprintf("%s:%d", file, line),
			Reason: reason, Snippet: reason, Source: tool, Confidence: confidence,
		}},
		Metadata: map[string]any{"source": tool, "external_rule_id": ruleID},
	}
}
