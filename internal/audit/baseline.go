package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
)

type BaselineFinding struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Title       string `json:"title"`
	Snippet     string `json:"snippet,omitempty"`
}

type Baseline struct {
	SchemaVersion string            `json:"schema_version"`
	CreatedAt     string            `json:"created_at"`
	Files         map[string]string `json:"files,omitempty"`
	Findings      []BaselineFinding `json:"findings"`
}

// Fingerprint identifies a finding by rule/file/snippet/title, excluding line
// numbers and confidence so unchanged issues stay stable across line shifts
// and AI status changes.
func Fingerprint(f domain.Finding) string {
	snippet := ""
	for _, evidence := range f.Evidence {
		if strings.TrimSpace(evidence.Snippet) != "" {
			snippet = evidence.Snippet
			break
		}
	}
	if snippet == "" {
		snippet = f.Description
	}
	normalize := func(value string) string {
		return strings.Join(strings.Fields(filepath.ToSlash(value)), " ")
	}
	base := normalize(f.RuleID) + "|" + normalize(f.Location.File) + "|" + normalize(snippet) + "|" + normalize(f.Title)
	sum := sha256.Sum256([]byte(base))
	return hex.EncodeToString(sum[:])
}

func BuildBaseline(target string, result domain.ScanResult, scanCfg config.ScanConfig) (Baseline, error) {
	files, err := scanner.Discover(target, scanCfg)
	if err != nil {
		return Baseline{}, err
	}
	fileHashes := make(map[string]string, len(files))
	for _, file := range files {
		data, err := os.ReadFile(file.Path)
		if err != nil {
			return Baseline{}, fmt.Errorf("hash %s: %w", file.Rel, err)
		}
		sum := sha256.Sum256(data)
		fileHashes[file.Rel] = hex.EncodeToString(sum[:])
	}
	findings := make([]BaselineFinding, 0, len(result.Findings))
	for _, finding := range result.Findings {
		snippet := ""
		if len(finding.Evidence) > 0 {
			snippet = finding.Evidence[0].Snippet
		}
		findings = append(findings, BaselineFinding{
			Fingerprint: Fingerprint(finding),
			RuleID:      finding.RuleID,
			File:        finding.Location.File,
			Line:        finding.Location.Line,
			Title:       finding.Title,
			Snippet:     snippet,
		})
	}
	return Baseline{
		SchemaVersion: "1",
		CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		Files:         fileHashes,
		Findings:      findings,
	}, nil
}

func SaveBaseline(path string, baseline Baseline) error {
	if baseline.SchemaVersion == "" {
		baseline.SchemaVersion = "1"
	}
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

func LoadBaseline(path string) (Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Baseline{}, err
	}
	var baseline Baseline
	if err := json.Unmarshal(data, &baseline); err != nil {
		return Baseline{}, fmt.Errorf("parse baseline: %w", err)
	}
	if baseline.SchemaVersion != "1" {
		return Baseline{}, fmt.Errorf("unsupported baseline schema_version %q", baseline.SchemaVersion)
	}
	return baseline, nil
}

// DiffResult removes findings whose stable fingerprint already exists in the
// baseline; new or changed snippets remain reportable.
func DiffResult(result domain.ScanResult, baseline Baseline) domain.ScanResult {
	known := make(map[string]bool, len(baseline.Findings))
	for _, finding := range baseline.Findings {
		known[finding.Fingerprint] = true
	}
	kept := make([]domain.Finding, 0, len(result.Findings))
	for _, finding := range result.Findings {
		if known[Fingerprint(finding)] {
			continue
		}
		kept = append(kept, finding)
	}
	result.Findings = kept
	result.Summary = scanner.Summarize(kept)
	return result
}
