package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/sast"
)

const engineSARIF = `{"version":"2.1.0","runs":[{"results":[{"ruleId":"rule-9","level":"error","message":{"text":"external hit"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.py"},"region":{"startLine":1,"startColumn":1}}}]}]}]}`

func TestEngineRunsExternalSASTAndMerges(t *testing.T) {
	target := writeSource(t, "x = 1\n")
	adapter := &sast.Adapter{
		LookPath: func(string) (string, error) { return "semgrep", nil },
		RunCommand: func(context.Context, string, []string, string) ([]byte, []byte, int, error) {
			return []byte(engineSARIF), nil, 0, nil
		},
	}
	engine := New(nil, config.Default().Scan, config.Default().Audit)
	engine.SAST = adapter
	result, err := engine.Run(context.Background(), Options{
		Target: target, Workflow: "unit-review", SASTTools: []string{"semgrep"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].RuleID != "semgrep:rule-9" {
		t.Fatalf("unexpected merged findings: %+v", result.Findings)
	}
	if result.Findings[0].Status != "needs_validation" {
		t.Fatalf("external finding should need validation: %+v", result.Findings[0])
	}
	statuses, _ := result.Coverage["sast_status"].(map[string]any)
	if statuses["semgrep"] != sast.StatusCompleted {
		t.Fatalf("unexpected sast coverage: %+v", result.Coverage)
	}
}

func TestEngineRecordsMissingSASTAsNotRun(t *testing.T) {
	target := writeSource(t, "x = 1\n")
	adapter := &sast.Adapter{
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		RunCommand: func(context.Context, string, []string, string) ([]byte, []byte, int, error) {
			t.Fatal("runner must not be called when binary is missing")
			return nil, nil, 0, nil
		},
	}
	engine := New(nil, config.Default().Scan, config.Default().Audit)
	engine.SAST = adapter
	result, err := engine.Run(context.Background(), Options{
		Target: target, Workflow: "unit-review", SASTTools: []string{"bandit"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("missing SAST tool should not produce findings: %+v", result.Findings)
	}
	statuses, _ := result.Coverage["sast_status"].(map[string]any)
	if statuses["bandit"] != sast.StatusNotRun {
		t.Fatalf("expected not_run coverage: %+v", result.Coverage)
	}
	errorsMap, _ := result.Coverage["sast_errors"].(map[string]any)
	if errorsMap["bandit"] == nil {
		t.Fatalf("expected sast error detail: %+v", result.Coverage)
	}
}
