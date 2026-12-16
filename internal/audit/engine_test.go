package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
)

func writeSource(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func verdictJSON(status, snippet string, line int) string {
	data, _ := json.Marshal(map[string]any{
		"status": status, "confidence": 0.95, "reason": "verified against source",
		"evidence_line": line, "evidence_snippet": snippet, "recommendation": "rotate secret",
	})
	return string(data)
}

func TestEngineUnitReviewWithVerifier(t *testing.T) {
	target := writeSource(t, "password = \"secret-value-123\"\n")
	calls := 0
	prov := provider.FuncProvider(func(_ context.Context, req provider.Request) (provider.Response, error) {
		calls++
		if len(req.Messages) != 2 || !strings.Contains(req.Messages[0].Content, "independent security verifier") {
			t.Fatalf("unexpected messages: %+v", req.Messages)
		}
		return provider.Response{Content: verdictJSON("confirmed", "password = \"secret-value-123\"", 1), Usage: provider.Usage{TotalTokens: 20}}, nil
	})
	engine := New(prov, config.Default().Scan, config.Default().Audit)
	result, err := engine.Run(context.Background(), Options{Target: target, Workflow: "unit-review", Model: "mock"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Status != domain.StatusConfirmed {
		t.Fatalf("unexpected findings: %+v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.Confidence != 0.95 || len(finding.Evidence) != 2 || finding.Evidence[1].Type != "ai_verification" {
		t.Fatalf("verification was not applied: %+v", finding)
	}
	if calls != 1 || result.Coverage["ai_verified"] != 1 || result.Coverage["tokens_spent"] != 20 {
		t.Fatalf("unexpected coverage/calls: calls=%d coverage=%+v", calls, result.Coverage)
	}
}

func TestEngineCanRejectFindingViaVerifier(t *testing.T) {
	target := writeSource(t, "password = \"secret-value-123\"\n")
	prov := provider.FuncProvider(func(context.Context, provider.Request) (provider.Response, error) {
		return provider.Response{Content: verdictJSON("rejected", "password = \"secret-value-123\"", 1)}, nil
	})
	engine := New(prov, config.Default().Scan, config.Default().Audit)
	result, err := engine.Run(context.Background(), Options{Target: target, Workflow: "unit-review", Model: "mock"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Status != domain.StatusRejected {
		t.Fatalf("verifier rejection was not applied: %+v", result.Findings)
	}
	if result.Coverage["ai_verified"] != 1 {
		t.Fatalf("unexpected coverage: %+v", result.Coverage)
	}
}

func TestEngineInvalidVerdictKeepsFindingAndRecordsError(t *testing.T) {
	target := writeSource(t, "password = \"secret-value-123\"\n")
	prov := provider.FuncProvider(func(context.Context, provider.Request) (provider.Response, error) {
		return provider.Response{Content: "not-json"}, nil
	})
	engine := New(prov, config.Default().Scan, config.Default().Audit)
	result, err := engine.Run(context.Background(), Options{Target: target, Workflow: "unit-review", Model: "mock"})
	if err != nil {
		t.Fatal(err)
	}
	finding := result.Findings[0]
	if finding.Status != domain.StatusConfirmed {
		t.Fatalf("invalid AI output should not change deterministic status: %+v", finding)
	}
	if finding.Metadata["ai_verification_error"] == nil {
		t.Fatalf("missing verification error metadata: %+v", finding.Metadata)
	}
	if result.Coverage["verification_failed"] != 1 || result.Coverage["ai_verified"] != 0 {
		t.Fatalf("unexpected coverage: %+v", result.Coverage)
	}
}

func TestEngineBudgetLimitsVerifierCalls(t *testing.T) {
	target := writeSource(t, "password = \"secret-value-123\"\napi_key = \"sk-live-123456\"\n")
	cfg := config.Default()
	cfg.Audit.MaxUnits = 1
	calls := 0
	prov := provider.FuncProvider(func(_ context.Context, req provider.Request) (provider.Response, error) {
		calls++
		return provider.Response{Content: verdictJSON("confirmed", "password = \"secret-value-123\"", 1)}, nil
	})
	engine := New(prov, cfg.Scan, cfg.Audit)
	result, err := engine.Run(context.Background(), Options{Target: target, Workflow: "unit-review", Model: "mock"})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || result.Coverage["budget_skipped"] != 1 || result.Coverage["ai_attempted"] != 1 {
		t.Fatalf("unexpected budget behavior: calls=%d coverage=%+v", calls, result.Coverage)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("expected both static findings, got %d", len(result.Findings))
	}
}

func TestEngineDiffReviewAgainstBaseline(t *testing.T) {
	target := writeSource(t, "password = \"secret-value-123\"\n")
	result, err := New(nil, config.Default().Scan, config.Default().Audit).Run(context.Background(), Options{Target: target, Workflow: "unit-review"})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := BuildBaseline(target, result, config.Default().Scan)
	if err != nil {
		t.Fatal(err)
	}
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	if err := SaveBaseline(baselinePath, baseline); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "app.py"), []byte("password = \"secret-value-123\"\napi_key = \"sk-live-123456\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	prov := provider.FuncProvider(func(context.Context, provider.Request) (provider.Response, error) {
		calls++
		return provider.Response{Content: verdictJSON("confirmed", "api_key = \"sk-live-123456\"", 2)}, nil
	})
	engine := New(prov, config.Default().Scan, config.Default().Audit)
	diffResult, err := engine.Run(context.Background(), Options{
		Target: target, Workflow: "diff-review", BaselinePath: baselinePath, Model: "mock",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(diffResult.Findings) != 1 || diffResult.Findings[0].Location.Line != 2 {
		t.Fatalf("baseline filtering failed: %+v", diffResult.Findings)
	}
	if calls != 1 || diffResult.Coverage["baseline_filtered"] != 1 || diffResult.Coverage["ai_verified"] != 1 {
		t.Fatalf("unexpected diff review coverage: calls=%d coverage=%+v", calls, diffResult.Coverage)
	}
	if _, err := engine.Run(context.Background(), Options{Target: target, Workflow: "diff-review"}); err == nil {
		t.Fatal("diff-review without baseline should fail")
	}
}
