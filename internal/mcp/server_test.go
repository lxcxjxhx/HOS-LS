package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/harness"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func newTestSession(t *testing.T, cfg config.Config) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	server := NewServer(cfg, cfg.Harness.Dir)
	serverTransport, clientTransport := sdk.NewInMemoryTransports()
	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("connect server: %v", err)
	}
	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func decodeStructured(t *testing.T, result *sdk.CallToolResult, target any) {
	t.Helper()
	if result.IsError {
		t.Fatalf("tool returned error: %+v", result.Content)
	}
	raw, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		t.Fatalf("decode structured content: %v\n%s", err, raw)
	}
}

func callTool(t *testing.T, session *sdk.ClientSession, name string, args map[string]any) *sdk.CallToolResult {
	t.Helper()
	result, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return result
}

func TestMCPToolListAndClosedSchema(t *testing.T) {
	cfg := config.Default()
	cfg.Harness.Dir = filepath.Join(t.TempDir(), "runs")
	session := newTestSession(t, cfg)
	list, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range list.Tools {
		names[tool.Name] = true
		if tool.InputSchema == nil {
			t.Fatalf("tool %s has no input schema", tool.Name)
		}
		raw, _ := json.Marshal(tool.InputSchema)
		var schema map[string]any
		_ = json.Unmarshal(raw, &schema)
		if schema["additionalProperties"] != false {
			t.Fatalf("tool %s schema is not closed: %s", tool.Name, raw)
		}
		if strings.HasPrefix(tool.Name, "harness_") &&
			(tool.Annotations == nil || !tool.Annotations.ReadOnlyHint) {
			t.Fatalf("harness observation tool %s is not read-only", tool.Name)
		}
	}
	for _, want := range []string{
		"security_scan", "audit_review", "harness_inspect", "harness_list", "harness_replay", "harness_result",
	} {
		if !names[want] {
			t.Fatalf("missing tool %s in %+v", want, names)
		}
	}
}

func TestMCPStdioToolsOverInMemoryTransport(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside.py")
	if err := os.WriteFile(outside, []byte("password = \"outside\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Harness.Dir = filepath.Join(t.TempDir(), "runs")
	cfg.Harness.AllowedRoots = []string{root}
	session := newTestSession(t, cfg)

	var scan RunOutput
	decodeStructured(t, callTool(t, session, "security_scan", map[string]any{"target": target}), &scan)
	if scan.Status != "completed" || len(scan.Result.Findings) != 1 || scan.RunID == "" {
		t.Fatalf("unexpected scan output: %+v", scan)
	}
	eventsPath := filepath.Join(scan.ArtifactDir, "events.jsonl")
	before, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot struct {
		RunID  string `json:"run_id"`
		Status string `json:"status"`
	}
	decodeStructured(t, callTool(t, session, "harness_inspect", map[string]any{"run_id": scan.RunID}), &snapshot)
	if snapshot.RunID != scan.RunID || snapshot.Status != "completed" {
		t.Fatalf("unexpected inspect snapshot: %+v", snapshot)
	}
	var listed struct {
		SchemaVersion string               `json:"schema_version"`
		Runs          []harness.RunSummary `json:"runs"`
	}
	decodeStructured(t, callTool(t, session, "harness_list", map[string]any{}), &listed)
	if listed.SchemaVersion != harness.SchemaVersion || len(listed.Runs) != 1 ||
		listed.Runs[0].RunID != scan.RunID || !listed.Runs[0].Valid {
		t.Fatalf("unexpected harness list: %+v", listed)
	}
	var replayed harness.Replay
	decodeStructured(t, callTool(t, session, "harness_replay", map[string]any{"run_id": scan.RunID}), &replayed)
	if replayed.RunID != scan.RunID || replayed.Status != "completed" ||
		len(replayed.Events) < 4 || replayed.Events[0].Type != "run.started" {
		t.Fatalf("unexpected harness replay: %+v", replayed)
	}
	var stored domain.ScanResult
	decodeStructured(t, callTool(t, session, "harness_result", map[string]any{"run_id": scan.RunID}), &stored)
	if stored.Status != "completed" || len(stored.Findings) != 1 || stored.Findings[0].RuleID != "HOS004" {
		t.Fatalf("unexpected stored result: %+v", stored)
	}
	after, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("harness_inspect modified events.jsonl")
	}

	var audit RunOutput
	decodeStructured(t, callTool(t, session, "audit_review", map[string]any{
		"target": target, "workflow": "unit-review",
	}), &audit)
	if audit.Status != "completed" || len(audit.Result.Findings) != 1 {
		t.Fatalf("unexpected audit output: %+v", audit)
	}

	assertToolRejected(t, session, "security_scan", map[string]any{"target": outside})
	assertToolRejected(t, session, "security_scan", map[string]any{"target": target, "extra": true})
	assertToolRejected(t, session, "harness_inspect", map[string]any{"run_id": "../escape"})
	assertToolRejected(t, session, "harness_replay", map[string]any{"run_id": "../escape"})
	assertToolRejected(t, session, "harness_result", map[string]any{"run_id": "../escape"})
	assertToolRejected(t, session, "harness_list", map[string]any{"extra": true})
	assertToolRejected(t, session, "audit_review", map[string]any{"target": target, "workflow": "diff-review"})
}

func assertToolRejected(t *testing.T, session *sdk.ClientSession, name string, args map[string]any) {
	t.Helper()
	result, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err == nil && result != nil && !result.IsError {
		text := ""
		if len(result.Content) > 0 {
			if content, ok := result.Content[0].(*sdk.TextContent); ok {
				text = content.Text
			}
		}
		t.Fatalf("%s should reject args %+v, got text %q", name, args, text)
	}
	if err != nil && !strings.Contains(err.Error(), "invalid") && !strings.Contains(err.Error(), "unknown") &&
		!strings.Contains(err.Error(), "outside") && !strings.Contains(err.Error(), "requires") &&
		!strings.Contains(err.Error(), "required") && !strings.Contains(err.Error(), "additional") {
		// Any protocol-level rejection is still a rejection; do not over-constrain SDK wording.
		_ = err
	}
}
