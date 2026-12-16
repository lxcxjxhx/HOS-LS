package harness

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

func writeTarget(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "app.py")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunInspectAndCompletedResume(t *testing.T) {
	target := writeTarget(t, "password = \"secret-value-123\"\n")
	dir := filepath.Join(t.TempDir(), "runs")
	reg := NewScanRegistry(config.Default().Scan, nil)
	runner := NewRunner(dir, reg)
	run, err := runner.RunScan(context.Background(), target)
	if err != nil {
		t.Fatalf("run scan: %v", err)
	}
	if run.Manifest.Status != "completed" || len(run.Result.Findings) != 1 {
		t.Fatalf("unexpected run: %+v", run)
	}
	for _, name := range []string{"manifest.json", "events.jsonl", "result.json"} {
		if _, err := os.Stat(filepath.Join(run.ArtifactDir, name)); err != nil {
			t.Fatalf("missing artifact %s: %v", name, err)
		}
	}
	snapshot, err := runner.Inspect(run.RunID)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if snapshot.Status != "completed" || snapshot.EventsCount < 4 || snapshot.Attempt != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	eventsPath := filepath.Join(run.ArtifactDir, "events.jsonl")
	before, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := runner.Resume(context.Background(), run.RunID)
	if err != nil {
		t.Fatalf("completed resume: %v", err)
	}
	if !resumed.Resumed || len(resumed.Result.Findings) != 1 {
		t.Fatalf("unexpected resumed run: %+v", resumed)
	}
	after, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("completed resume must not append events")
	}

	// Corrupting a stored artifact must be detected by inspect/resume.
	resultPath := filepath.Join(run.ArtifactDir, "result.json")
	if err := os.WriteFile(resultPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Inspect(run.RunID); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("tampered result should fail hash check, got %v", err)
	}
	if _, err := runner.Resume(context.Background(), run.RunID); err == nil {
		t.Fatal("tampered resume should fail")
	}
}

func TestFailedRunResumeRetries(t *testing.T) {
	target := writeTarget(t, "x = 1\n")
	dir := filepath.Join(t.TempDir(), "runs")
	var calls int32
	reg := NewRegistry()
	err := reg.Register(ToolSpec{
		Name:        "security_scan",
		Description: "failing-then-succeeding scan",
		InputSchema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"target": map[string]any{"type": "string"}},
			"required":             []any{"target"},
			"additionalProperties": false,
		},
		Handler: func(_ context.Context, _ map[string]any) (any, error) {
			attempt := atomic.AddInt32(&calls, 1)
			if attempt == 1 {
				return nil, os.ErrPermission
			}
			return domain.ScanResult{SchemaVersion: domain.SchemaVersion, Target: target, Status: "completed", Findings: []domain.Finding{}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(dir, reg)
	run, err := runner.RunScan(context.Background(), target)
	if err == nil {
		t.Fatal("first run should fail")
	}
	snapshot, inspectErr := runner.Inspect(run.RunID)
	if inspectErr != nil {
		t.Fatalf("inspect failed run: %v", inspectErr)
	}
	if snapshot.Status != "failed" || snapshot.Attempt != 1 {
		t.Fatalf("unexpected failed snapshot: %+v", snapshot)
	}
	resumed, err := runner.Resume(context.Background(), run.RunID)
	if err != nil {
		t.Fatalf("resume retry: %v", err)
	}
	if !resumed.Resumed || resumed.Manifest.Status != "completed" || atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("unexpected resumed state: %+v calls=%d", resumed.Manifest, calls)
	}
	snapshot, err = runner.Inspect(run.RunID)
	if err != nil {
		t.Fatalf("inspect completed resumed run: %v", err)
	}
	if snapshot.Status != "completed" || snapshot.Attempt != 2 {
		t.Fatalf("unexpected resumed snapshot: %+v", snapshot)
	}
	events, err := readEvents(filepath.Join(run.ArtifactDir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	types := make(map[string]int)
	for _, event := range events {
		types[event.Type]++
	}
	if types["run.resumed"] != 1 || types["tool.call"] != 2 || types["tool.result"] != 1 {
		t.Fatalf("unexpected event types: %+v", types)
	}
}

func TestInspectRejectsBadIDAndCorruption(t *testing.T) {
	dir := t.TempDir()
	runner := NewRunner(dir, NewRegistry())
	for _, id := range []string{"../outside", "a/b", "a\\b", "..", ""} {
		if _, err := runner.Inspect(id); err == nil {
			t.Fatalf("bad run id %q should fail", id)
		}
	}
	if _, err := runner.Inspect("run-missing"); err == nil {
		t.Fatal("missing run should fail")
	}
	target := writeTarget(t, "x = 1\n")
	run, err := NewRunner(dir, NewScanRegistry(config.Default().Scan, nil)).RunScan(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	eventsPath := filepath.Join(run.ArtifactDir, "events.jsonl")
	f, err := os.OpenFile(eventsPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("not-json\n")
	_ = f.Close()
	if _, err := runner.Inspect(run.RunID); err == nil {
		t.Fatal("corrupt events should fail inspect")
	}
	manifestPath := filepath.Join(run.ArtifactDir, "manifest.json")
	data, _ := json.Marshal(map[string]any{"schema_version": "1"})
	if err := os.WriteFile(manifestPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Inspect(run.RunID); err == nil {
		t.Fatal("manifest missing run_id should fail")
	}
}
