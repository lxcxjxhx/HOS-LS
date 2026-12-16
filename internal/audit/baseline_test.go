package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
)

func baselineFinding(line int, snippet string) domain.Finding {
	return domain.Finding{
		ID: "f-test", RuleID: "HOS004", Title: "Hardcoded credentials",
		Description: "literal", Severity: domain.SeverityHigh, Status: domain.StatusConfirmed, Confidence: 0.85,
		Location: domain.Location{File: "app.py", Line: line},
		Evidence: []domain.Evidence{{Type: "code_line", Location: "app.py", Reason: "literal", Snippet: snippet}},
	}
}

func TestFingerprintStableAcrossLineShiftAndSnippetChange(t *testing.T) {
	first := Fingerprint(baselineFinding(1, "password = \"secret\""))
	shifted := Fingerprint(baselineFinding(9, "password = \"secret\""))
	if first != shifted {
		t.Fatalf("fingerprint should ignore line shifts: %q != %q", first, shifted)
	}
	changed := Fingerprint(baselineFinding(1, "password = \"other\""))
	if changed == first {
		t.Fatal("changed snippet must change fingerprint")
	}
}

func TestBuildSaveLoadAndDiffResult(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "src")
	if err := os.MkdirAll(source, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "app.py"), []byte("password = \"secret\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Scan
	result, err := scanner.Scan(source, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(result.Findings))
	}
	baseline, err := BuildBaseline(source, result, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.SchemaVersion != "1" || len(baseline.Findings) != 1 || baseline.Files["app.py"] == "" {
		t.Fatalf("unexpected baseline: %+v", baseline)
	}
	path := filepath.Join(dir, "baseline.json")
	if err := SaveBaseline(path, baseline); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Findings[0].Fingerprint != baseline.Findings[0].Fingerprint {
		t.Fatal("baseline roundtrip changed fingerprint")
	}
	filtered := DiffResult(result, loaded)
	if len(filtered.Findings) != 0 || filtered.Summary["total"] != 0 {
		t.Fatalf("baseline findings should be filtered: %+v", filtered.Findings)
	}
	newResult := result
	newResult.Findings = []domain.Finding{baselineFinding(1, "password = \"new-secret\"")}
	filtered = DiffResult(newResult, loaded)
	if len(filtered.Findings) != 1 {
		t.Fatalf("changed finding should remain: %+v", filtered.Findings)
	}
	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(path); err == nil {
		t.Fatal("corrupt baseline should fail")
	}
}
