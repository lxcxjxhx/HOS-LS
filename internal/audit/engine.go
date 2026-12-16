// Package audit implements deterministic candidate collection, optional
// independent AI verification, baseline diff filtering and RunResult assembly.
package audit

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
	"github.com/lxcxjxhx/hos-ls/internal/sast"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
)

type Options struct {
	Target       string
	Workflow     string
	BaselinePath string
	Model        string
	MaxTokens    int
	Temperature  float64
	SASTTools    []string
}

type Engine struct {
	Provider provider.Provider
	ScanCfg  config.ScanConfig
	AuditCfg config.AuditConfig
	SAST     *sast.Adapter
	Now      func() time.Time
}

func New(prov provider.Provider, scanCfg config.ScanConfig, auditCfg config.AuditConfig) *Engine {
	return &Engine{Provider: prov, ScanCfg: scanCfg, AuditCfg: auditCfg, Now: time.Now}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) Run(ctx context.Context, opts Options) (domain.ScanResult, error) {
	workflow := opts.Workflow
	if workflow == "" {
		workflow = e.AuditCfg.Workflow
	}
	if workflow != "unit-review" && workflow != "diff-review" {
		return domain.ScanResult{}, fmt.Errorf("unsupported audit workflow %q", workflow)
	}
	if workflow == "diff-review" && strings.TrimSpace(opts.BaselinePath) == "" {
		return domain.ScanResult{}, fmt.Errorf("diff-review requires --baseline")
	}
	started := e.now().UTC()
	result, err := scanner.Scan(opts.Target, e.ScanCfg)
	if err != nil {
		return domain.ScanResult{}, err
	}
	coverage := map[string]any{
		"workflow":   workflow,
		"ai_enabled": e.Provider != nil,
	}
	if len(opts.SASTTools) > 0 {
		adapter := e.SAST
		if adapter == nil {
			adapter = sast.NewAdapter()
		}
		statuses := map[string]any{}
		errorsMap := map[string]any{}
		counts := map[string]any{}
		for _, rawTool := range opts.SASTTools {
			tool := strings.ToLower(strings.TrimSpace(rawTool))
			if tool == "" {
				continue
			}
			sastResult := adapter.Run(ctx, tool, opts.Target)
			statuses[tool] = sastResult.Status
			if sastResult.Error != "" {
				errorsMap[tool] = sastResult.Error
			}
			if sastResult.Status == sast.StatusCompleted {
				result.Findings = append(result.Findings, sastResult.Findings...)
				counts[tool] = len(sastResult.Findings)
			}
		}
		coverage["sast_status"] = statuses
		coverage["sast_findings"] = counts
		if len(errorsMap) > 0 {
			coverage["sast_errors"] = errorsMap
		}
		sort.SliceStable(result.Findings, func(i, j int) bool {
			if result.Findings[i].Location.File != result.Findings[j].Location.File {
				return result.Findings[i].Location.File < result.Findings[j].Location.File
			}
			if result.Findings[i].Location.Line != result.Findings[j].Location.Line {
				return result.Findings[i].Location.Line < result.Findings[j].Location.Line
			}
			return result.Findings[i].RuleID < result.Findings[j].RuleID
		})
	}
	coverage["candidates_total"] = len(result.Findings)
	if opts.BaselinePath != "" {
		baseline, err := LoadBaseline(opts.BaselinePath)
		if err != nil {
			return domain.ScanResult{}, fmt.Errorf("load baseline: %w", err)
		}
		before := len(result.Findings)
		result = DiffResult(result, baseline)
		coverage["baseline_filtered"] = before - len(result.Findings)
	}
	coverage["candidates_for_review"] = len(result.Findings)

	if e.Provider != nil {
		files, err := scanner.Discover(opts.Target, e.ScanCfg)
		if err != nil {
			return domain.ScanResult{}, err
		}
		fileMap := make(map[string]string, len(files))
		for _, file := range files {
			fileMap[filepath.ToSlash(file.Rel)] = file.Path
		}
		maxUnits := e.AuditCfg.MaxUnits
		if maxUnits <= 0 {
			maxUnits = 200
		}
		maxTokens := e.AuditCfg.MaxTokens
		verifier := Verifier{Provider: e.Provider}
		attempted, verified, failed, budgetSkipped, spentTokens := 0, 0, 0, 0, 0
		for i := range result.Findings {
			if attempted >= maxUnits || (maxTokens > 0 && spentTokens >= maxTokens) {
				budgetSkipped += len(result.Findings) - i
				break
			}
			finding := &result.Findings[i]
			if ctx.Err() != nil {
				failed++
				markVerificationError(finding, ctx.Err())
				budgetSkipped += len(result.Findings) - i - 1
				break
			}
			path, ok := fileMap[filepath.ToSlash(finding.Location.File)]
			if !ok {
				failed++
				markVerificationError(finding, fmt.Errorf("file not found in scan scope: %s", finding.Location.File))
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				failed++
				markVerificationError(finding, err)
				continue
			}
			if bytes.IndexByte(data, 0) >= 0 {
				failed++
				markVerificationError(finding, fmt.Errorf("binary file cannot be verified"))
				continue
			}
			lines := strings.Split(string(data), "\n")
			attempted++
			verdict, usage, err := verifier.Verify(ctx, VerifyRequest{
				Finding: *finding, File: finding.Location.File, Lines: lines,
				Model: opts.Model, MaxTokens: opts.MaxTokens, Temperature: opts.Temperature,
			})
			spentTokens += usage.TotalTokens
			if err != nil {
				failed++
				markVerificationError(finding, err)
				continue
			}
			if err := applyVerdict(finding, verdict); err != nil {
				failed++
				markVerificationError(finding, err)
				continue
			}
			verified++
		}
		coverage["ai_attempted"] = attempted
		coverage["ai_verified"] = verified
		coverage["verification_failed"] = failed
		coverage["budget_skipped"] = budgetSkipped
		coverage["tokens_spent"] = spentTokens
		coverage["ai_units_budget"] = maxUnits
		coverage["ai_tokens_budget"] = maxTokens
	} else {
		coverage["ai_attempted"] = 0
		coverage["ai_verified"] = 0
		coverage["verification_failed"] = 0
		coverage["budget_skipped"] = 0
	}
	result.Coverage = coverage
	result.Status = "completed"
	result.Summary = scanner.Summarize(result.Findings)
	finished := e.now().UTC()
	result.StartedAt = started.Format(time.RFC3339Nano)
	result.FinishedAt = finished.Format(time.RFC3339Nano)
	result.DurationMS = finished.Sub(started).Milliseconds()
	return result, nil
}

func markVerificationError(finding *domain.Finding, err error) {
	if finding.Metadata == nil {
		finding.Metadata = map[string]any{}
	}
	finding.Metadata["ai_verification_error"] = err.Error()
}

func applyVerdict(finding *domain.Finding, verdict Verdict) error {
	updated := *finding
	updated.Evidence = append([]domain.Evidence{}, finding.Evidence...)
	updated.Status = verdict.Status
	updated.Confidence = verdict.Confidence
	if verdict.Recommendation != "" {
		updated.Recommendation = verdict.Recommendation
	}
	if updated.Metadata == nil {
		updated.Metadata = map[string]any{}
	} else {
		copied := make(map[string]any, len(updated.Metadata))
		for key, value := range updated.Metadata {
			copied[key] = value
		}
		updated.Metadata = copied
	}
	updated.Metadata["ai_verification"] = map[string]any{
		"status": verdict.Status, "confidence": verdict.Confidence, "reason": verdict.Reason,
		"evidence_line": verdict.EvidenceLine, "evidence_snippet": verdict.EvidenceSnippet,
	}
	updated.Evidence = append(updated.Evidence, domain.Evidence{
		Type: "ai_verification", Location: fmt.Sprintf("%s:%d", finding.Location.File, verdict.EvidenceLine),
		Reason: verdict.Reason, Snippet: verdict.EvidenceSnippet,
		Source: "ai_verifier", Confidence: verdict.Confidence,
	})
	if err := updated.Validate(); err != nil {
		return fmt.Errorf("invalid verified finding: %w", err)
	}
	*finding = updated
	return nil
}
