package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

func invoke(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := invoke("version")
	if code != 0 || !strings.Contains(out, "R00F00SP01") || !strings.Contains(out, "0.0.1-dev") {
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

func TestHarnessSkeleton(t *testing.T) {
	code, out, _ := invoke("harness", "--help")
	if code != 0 || !strings.Contains(out, "inspect") {
		t.Fatalf("harness help failed: code=%d out=%q", code, out)
	}
	code, _, errOut := invoke("harness", "inspect", "run-1")
	if code != 2 || !strings.Contains(errOut, "P4") {
		t.Fatalf("harness stub failed: code=%d err=%q", code, errOut)
	}
}
