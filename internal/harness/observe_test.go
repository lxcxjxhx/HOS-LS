package harness

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/config"
)

func TestListOrdersRunsAndMarksCorruptRun(t *testing.T) {
	target := writeTarget(t, "password = \"secret-value-123\"\n")
	dir := filepath.Join(t.TempDir(), "runs")
	reg := NewScanRegistry(config.Default().Scan, nil)

	firstRunner := NewRunner(dir, reg)
	firstRunner.Now = func() time.Time { return time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC) }
	first, err := firstRunner.RunScan(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	secondRunner := NewRunner(dir, reg)
	secondRunner.Now = func() time.Time { return time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC) }
	second, err := secondRunner.RunScan(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}

	reader := NewRunner(dir, nil)
	eventsPath := filepath.Join(first.ArtifactDir, "events.jsonl")
	before, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := reader.Replay(first.RunID)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if replay.RunID != first.RunID || replay.Status != "completed" || len(replay.Events) < 4 {
		t.Fatalf("unexpected replay: %+v", replay)
	}
	if replay.Events[0].Type != "run.started" || replay.Events[len(replay.Events)-1].Type != "run.completed" {
		t.Fatalf("unexpected replay event order: %+v", replay.Events)
	}
	after, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("replay modified events.jsonl")
	}
	if _, err := reader.Replay("../outside"); err == nil {
		t.Fatal("replay accepted invalid run id")
	}
	result, err := reader.Result(first.RunID)
	if err != nil {
		t.Fatalf("result: %v", err)
	}
	if result.Status != "completed" || len(result.Findings) != 1 {
		t.Fatalf("unexpected stored result: %+v", result)
	}

	f, err := os.OpenFile(filepath.Join(second.ArtifactDir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("not-json\n")
	_ = f.Close()

	runs, err := reader.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("expected two runs, got %+v", runs)
	}
	if runs[0].RunID != second.RunID || runs[1].RunID != first.RunID {
		t.Fatalf("runs are not ordered newest first: %+v", runs)
	}
	byID := map[string]RunSummary{}
	for _, run := range runs {
		byID[run.RunID] = run
	}
	if got := byID[first.RunID]; !got.Valid || got.Status != "completed" || got.EventsCount < 4 || got.Attempt != 1 {
		t.Fatalf("unexpected valid run summary: %+v", got)
	}
	if got := byID[second.RunID]; got.Valid || !strings.Contains(got.ValidationError, "corrupt") {
		t.Fatalf("corrupt run must be marked invalid: %+v", got)
	}
	if _, err := reader.Replay(second.RunID); err == nil {
		t.Fatal("replay of corrupt run should fail")
	}
}

func TestResultRejectsFailedRun(t *testing.T) {
	target := writeTarget(t, "x = 1\n")
	dir := filepath.Join(t.TempDir(), "runs")
	reg := NewRegistry()
	if err := reg.Register(ToolSpec{
		Name:        "security_scan",
		Description: "always fails",
		InputSchema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"target": map[string]any{"type": "string"}},
			"required":             []any{"target"},
			"additionalProperties": false,
		},
		Handler: func(context.Context, map[string]any) (any, error) {
			return nil, os.ErrPermission
		},
	}); err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(dir, reg).RunScan(context.Background(), target)
	if err == nil {
		t.Fatal("run should fail")
	}
	if _, err := NewRunner(dir, nil).Result(run.RunID); err == nil || !strings.Contains(err.Error(), "status is failed") {
		t.Fatalf("failed run result should be rejected, got %v", err)
	}
}

func TestListMissingDirectoryIsEmpty(t *testing.T) {
	runs, err := NewRunner(filepath.Join(t.TempDir(), "missing"), nil).List()
	if err != nil {
		t.Fatalf("list missing directory: %v", err)
	}
	if len(runs) != 0 {
		t.Fatalf("expected no runs, got %+v", runs)
	}
}
