package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/version"
)

func invoke(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := invoke("version")
	if code != 0 || !strings.Contains(out, version.ReleaseCode) || !strings.Contains(out, version.Version) {
		t.Fatalf("version failed: code=%d out=%q", code, out)
	}
	code, out, _ = invoke("help")
	if code != 0 || !strings.Contains(out, "harness") || !strings.Contains(out, "scan") {
		t.Fatalf("help failed: code=%d out=%q", code, out)
	}
}

func TestScanHelpContract(t *testing.T) {
	code, out, errOut := invoke("scan", "--help")
	if code != 0 || !strings.Contains(out+errOut, "--static-only") || !strings.Contains(out+errOut, "--config") {
		t.Fatalf("scan help failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = invoke("scan")
	if code != 2 || !strings.Contains(errOut, "requires a target") {
		t.Fatalf("scan without target: code=%d err=%q", code, errOut)
	}
}

func TestConfigValidate(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "hos-ls.yaml")
	if err := os.WriteFile(validPath, []byte("scan:\n  max_workers: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := invoke("config", "validate", "--config", validPath)
	if code != 0 || !strings.Contains(out, "config OK") {
		t.Fatalf("valid config failed: code=%d out=%q err=%q", code, out, errOut)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("scan:\n  unknown_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = invoke("config", "validate", badPath)
	if code != 1 || !strings.Contains(errOut, "config invalid") {
		t.Fatalf("bad config should fail: code=%d err=%q", code, errOut)
	}
}

func TestScanStaticJSONAndOutputFormats(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := invoke("scan", "--static-only", "--format", "json", target)
	if code != 0 {
		t.Fatalf("scan json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var result domain.ScanResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid scan JSON: %v\n%s", err, out)
	}
	if result.SchemaVersion != domain.SchemaVersion || result.Status != "completed" || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Findings[0].RuleID != "HOS004" || result.Findings[0].Status != domain.StatusConfirmed {
		t.Fatalf("unexpected finding: %+v", result.Findings[0])
	}

	sarifPath := filepath.Join(dir, "report.sarif")
	code, _, errOut = invoke("scan", "--static-only", "--output", sarifPath, target)
	if code != 0 {
		t.Fatalf("scan sarif failed: code=%d err=%q", code, errOut)
	}
	sarifBytes, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}

	mdPath := filepath.Join(dir, "report.md")
	code, _, errOut = invoke("scan", "--static-only", "--output", mdPath, target)
	if code != 0 {
		t.Fatalf("scan markdown failed: code=%d err=%q", code, errOut)
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdBytes), "Hardcoded credentials") || !strings.Contains(string(mdBytes), "app.py:1") {
		t.Fatalf("unexpected markdown report:\n%s", mdBytes)
	}
}

func TestScanErrors(t *testing.T) {
	code, _, errOut := invoke("scan", "--static-only", "--format", "html", "missing-target")
	if code != 1 || !strings.Contains(errOut, "unsupported report format") {
		t.Fatalf("invalid format: code=%d err=%q", code, errOut)
	}
	code, _, errOut = invoke("scan", "--static-only", "--format", "json", filepath.Join(t.TempDir(), "missing"))
	if code != 1 || !strings.Contains(errOut, "scan failed") {
		t.Fatalf("missing target: code=%d err=%q", code, errOut)
	}
}

func TestAuditWithMockProvider(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("missing API key header")
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if request["model"] != "mock-model" {
			t.Errorf("unexpected model: %v", request["model"])
		}
		verdict := `{"status":"confirmed","confidence":0.95,"reason":"verified against source","evidence_line":1,"evidence_snippet":"password = \"secret-value-123\"","recommendation":"rotate secret"}`
		response, _ := json.Marshal(map[string]any{
			"model":   "mock-model",
			"choices": []map[string]any{{"message": map[string]any{"content": verdict}}},
			"usage":   map[string]any{"total_tokens": 21},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}))
	defer server.Close()
	configPath := filepath.Join(dir, "hos-ls.v1.yaml")
	configYAML := fmt.Sprintf("ai:\n  provider: openai\n  model: mock-model\n  base_url: %s/v1\n  max_tokens: 200\n  timeout_seconds: 30\naudit:\n  workflow: unit-review\n  max_units: 10\n", server.URL)
	// The client expects the base URL to point at the OpenAI-compatible root.
	if err := os.WriteFile(configPath, []byte(configYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOS_LS_AI_API_KEY", "test-key")
	code, out, errOut := invoke("audit", "--ai", "--config", configPath, "--format", "json", target)
	if code != 0 {
		t.Fatalf("audit failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var result domain.ScanResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid audit json: %v\n%s", err, out)
	}
	if len(result.Findings) != 1 || result.Findings[0].Status != domain.StatusConfirmed || result.Findings[0].Confidence != 0.95 {
		t.Fatalf("unexpected audit findings: %+v", result.Findings)
	}
	if len(result.Findings[0].Evidence) != 2 || result.Findings[0].Evidence[1].Type != "ai_verification" {
		t.Fatalf("missing AI verification evidence: %+v", result.Findings[0].Evidence)
	}
	if atomic.LoadInt32(&calls) != 1 || result.Coverage["ai_verified"] != float64(1) {
		t.Fatalf("unexpected provider calls/coverage: calls=%d coverage=%+v", calls, result.Coverage)
	}
}

func TestAuditErrors(t *testing.T) {
	target := filepath.Join(t.TempDir(), "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := invoke("audit", "--workflow", "diff-review", target)
	if code != 1 || !strings.Contains(errOut, "requires --baseline") {
		t.Fatalf("diff-review without baseline: code=%d err=%q", code, errOut)
	}
	code, _, errOut = invoke("audit", "--workflow", "unknown", target)
	if code != 1 || !strings.Contains(errOut, "unsupported audit workflow") {
		t.Fatalf("unknown workflow: code=%d err=%q", code, errOut)
	}
	code, _, errOut = invoke("audit", "--sast", "not-a-tool", target)
	if code != 1 || !strings.Contains(errOut, "unsupported SAST tool") {
		t.Fatalf("unknown SAST tool: code=%d err=%q", code, errOut)
	}
}

func TestAuditHarnessAndBaselineWrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runsDir := filepath.Join(dir, "runs")
	baselinePath := filepath.Join(dir, "baseline.json")
	code, out, errOut := invoke("audit", "--harness", "--harness-dir", runsDir, "--workflow", "unit-review",
		"--write-baseline", baselinePath, "--format", "json", target)
	if code != 0 {
		t.Fatalf("harness audit failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var result domain.ScanResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %v %+v", err, result)
	}
	if _, err := os.Stat(baselinePath); err != nil {
		t.Fatalf("baseline not written: %v", err)
	}
	entries, err := os.ReadDir(runsDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("harness run artifacts missing: entries=%d err=%v", len(entries), err)
	}
	code, out, errOut = invoke("harness", "inspect", "--harness-dir", runsDir, entries[0].Name())
	if code != 0 || !strings.Contains(out, `"status": "completed"`) {
		t.Fatalf("harness inspect failed: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestMCPAndSkillsCLI(t *testing.T) {
	code, out, _ := invoke("mcp", "--help")
	if code != 0 || !strings.Contains(out, "mcp serve") {
		t.Fatalf("mcp help failed: code=%d out=%q", code, out)
	}
	code, out, errOut := invoke("mcp", "serve", "--help")
	if code != 0 || !strings.Contains(out+errOut, "harness-dir") {
		t.Fatalf("mcp serve help failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = invoke("skills", "list")
	if code != 0 {
		t.Fatalf("skills list failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "security-audit") || !strings.Contains(out, "security_scan") {
		t.Fatalf("skills list missing builtin skill:\n%s", out)
	}
}

func TestHarnessTools(t *testing.T) {
	code, out, errOut := invoke("harness", "--help")
	if code != 0 || !strings.Contains(out, "inspect") {
		t.Fatalf("harness help failed: code=%d out=%q", code, out)
	}
	code, out, errOut = invoke("harness", "tools")
	if code != 0 {
		t.Fatalf("harness tools failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var tools struct {
		SchemaVersion string `json:"schema_version"`
		Tools         []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal([]byte(out), &tools); err != nil {
		t.Fatalf("invalid tools json: %v\n%s", err, out)
	}
	names := map[string]bool{}
	for _, tool := range tools.Tools {
		names[tool.Name] = true
	}
	if tools.SchemaVersion != "1" || len(tools.Tools) != 2 || !names["security_scan"] || !names["audit_review"] {
		t.Fatalf("unexpected tools: %+v", tools)
	}
}

func TestHarnessScanInspectResume(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("password = \"secret-value-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runsDir := filepath.Join(dir, "runs")
	code, out, errOut := invoke("scan", "--harness", "--harness-dir", runsDir, "--static-only", "--format", "json", target)
	if code != 0 {
		t.Fatalf("harness scan failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var result domain.ScanResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || len(result.Findings) != 1 {
		t.Fatalf("unexpected harness scan result: %v %+v", err, result)
	}
	entries, err := os.ReadDir(runsDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one run directory: entries=%d err=%v", len(entries), err)
	}
	runID := entries[0].Name()
	code, out, errOut = invoke("harness", "inspect", "--harness-dir", runsDir, runID)
	if code != 0 {
		t.Fatalf("harness inspect failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var snapshot struct {
		Status      string `json:"status"`
		EventsCount int    `json:"events_count"`
		Attempt     int    `json:"attempt"`
	}
	if err := json.Unmarshal([]byte(out), &snapshot); err != nil {
		t.Fatalf("invalid inspect json: %v\n%s", err, out)
	}
	if snapshot.Status != "completed" || snapshot.EventsCount < 4 || snapshot.Attempt != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	eventsPath := filepath.Join(runsDir, runID, "events.jsonl")
	before, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut = invoke("harness", "resume", "--harness-dir", runsDir, runID)
	if code != 0 || !strings.Contains(out, `"status": "completed"`) {
		t.Fatalf("harness resume failed: code=%d out=%q err=%q", code, out, errOut)
	}
	after, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("completed resume must not modify events")
	}
	code, out, errOut = invoke("harness", "report", "--harness-dir", runsDir, "--format", "markdown", runID)
	if code != 0 || !strings.Contains(out, "HOS-LS Scan Report") || !strings.Contains(out, "app.py:1") {
		t.Fatalf("harness report failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = invoke("harness", "report", "--harness-dir", runsDir, "--format", "json", runID)
	if code != 0 {
		t.Fatalf("harness json report failed: code=%d err=%q", code, errOut)
	}
	var reported domain.ScanResult
	if err := json.Unmarshal([]byte(out), &reported); err != nil || len(reported.Findings) != 1 {
		t.Fatalf("unexpected harness report: %v %+v", err, reported)
	}
	afterReport, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(afterReport) {
		t.Fatal("harness report must not modify events")
	}
	code, _, errOut = invoke("harness", "inspect", "--harness-dir", runsDir, "no-such-run")
	if code != 1 || !strings.Contains(errOut, "harness inspect failed") {
		t.Fatalf("missing run should fail: code=%d err=%q", code, errOut)
	}
}
