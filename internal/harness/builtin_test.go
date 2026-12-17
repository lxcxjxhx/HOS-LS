package harness

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
)

func TestBuiltinRegistryExposesScanAndAuditContracts(t *testing.T) {
	views := NewBuiltinRegistry(config.Default(), nil).List()
	names := map[string]bool{}
	for _, view := range views {
		names[view.Name] = true
		if closed, ok := view.InputSchema["additionalProperties"].(bool); !ok || closed {
			t.Fatalf("tool %s schema is not closed", view.Name)
		}
	}
	for _, want := range []string{"security_scan", "audit_review"} {
		if !names[want] {
			t.Fatalf("missing built-in tool %s in %+v", want, names)
		}
	}
}

func TestAuditResumeReconstructsRegistryAndRecordedOptions(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(dir, "baseline.json")
	runs := filepath.Join(dir, "runs")
	cfg := config.Default()
	cfg.Harness.AllowedRoots = []string{dir}

	var calls int32
	prov := provider.FuncProvider(func(_ context.Context, _ provider.Request) (provider.Response, error) {
		atomic.AddInt32(&calls, 1)
		content := `{"status":"confirmed","confidence":0.95,"reason":"verified against source","evidence_line":1,"evidence_snippet":"password = \"secret-value-123\"","recommendation":"rotate secret"}`
		return provider.Response{Content: content, Usage: provider.Usage{TotalTokens: 12}}, nil
	})

	runner := NewRunner(runs, NewBuiltinRegistry(cfg, prov))
	args := map[string]any{
		"target": target, "workflow": "diff-review", "baseline": baseline,
		"use_ai": true, "sast": []string{"semgrep"},
	}
	failed, err := runner.RunTool(context.Background(), "audit_review", args)
	if err == nil {
		t.Fatal("audit with missing baseline should fail")
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatal("provider must not run when audit fails before verification")
	}
	if failed.Manifest.Status != "failed" {
		t.Fatalf("unexpected failed manifest: %+v", failed.Manifest)
	}

	if err := os.WriteFile(baseline, []byte(`{"schema_version":"1","created_at":"2026-12-17T00:00:00Z","findings":[]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resumed, err := NewRunner(runs, NewBuiltinRegistry(cfg, prov)).Resume(context.Background(), failed.RunID)
	if err != nil {
		t.Fatalf("resume audit: %v", err)
	}
	if !resumed.Resumed || resumed.Manifest.Status != "completed" {
		t.Fatalf("unexpected resumed audit: %+v", resumed)
	}
	if atomic.LoadInt32(&calls) == 0 {
		t.Fatal("resumed audit ignored recorded use_ai option")
	}
	coverage := resumed.Result.Coverage
	if aiEnabled, _ := coverage["ai_enabled"].(bool); !aiEnabled {
		t.Fatalf("resumed audit did not enable AI: %+v", coverage)
	}
	if statuses, ok := coverage["sast_status"].(map[string]any); !ok || statuses["semgrep"] == nil {
		t.Fatalf("resumed audit lost recorded SAST option: %+v", coverage)
	}
	if verified, _ := coverage["ai_verified"].(int); verified < 1 {
		t.Fatalf("resumed audit did not verify a finding: %+v", coverage)
	}

	beforeCalls := atomic.LoadInt32(&calls)
	eventsPath := filepath.Join(resumed.ArtifactDir, "events.jsonl")
	beforeEvents, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewRunner(runs, NewBuiltinRegistry(cfg, prov)).Resume(context.Background(), failed.RunID)
	if err != nil {
		t.Fatalf("completed audit resume: %v", err)
	}
	if !again.Resumed || atomic.LoadInt32(&calls) != beforeCalls {
		t.Fatal("completed audit resume must not call the provider")
	}
	afterEvents, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeEvents) != string(afterEvents) {
		t.Fatal("completed audit resume must not append events")
	}
}
