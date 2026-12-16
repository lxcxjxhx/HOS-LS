package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
)

func fixtureRoot() string {
	return filepath.Join("..", "..", "tests", "fixtures", "v1")
}

func TestScanDirectoryFindsRulesAndSkipsIgnored(t *testing.T) {
	cfg := config.Default().Scan
	result, err := Scan(fixtureRoot(), cfg)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if result.Status != "completed" || result.SchemaVersion != "1" {
		t.Fatalf("unexpected result: %+v", result)
	}
	ruleIDs := map[string]bool{}
	files := map[string]bool{}
	for _, finding := range result.Findings {
		ruleIDs[finding.RuleID] = true
		files[finding.Location.File] = true
		if err := finding.Validate(); err != nil {
			t.Fatalf("invalid finding: %v", err)
		}
	}
	for _, id := range []string{"HOS001", "HOS002", "HOS003", "HOS004"} {
		if !ruleIDs[id] {
			t.Fatalf("missing rule %s in %+v", id, result.Findings)
		}
	}
	if files["safe.py"] {
		t.Fatal("safe.py should not produce findings")
	}
	for file := range files {
		if strings.Contains(file, "node_modules") || strings.Contains(file, "ignored") {
			t.Fatalf("excluded fixture was scanned: %s", file)
		}
	}
	if result.Summary["total"] != len(result.Findings) || result.Summary["confirmed"] != len(result.Findings) {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
}

func TestDiscoverFileAndRejectMissing(t *testing.T) {
	target := filepath.Join(fixtureRoot(), "hardcoded_secrets.py")
	files, err := Discover(target, config.Default().Scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Rel != "hardcoded_secrets.py" {
		t.Fatalf("unexpected discover result: %+v", files)
	}
	if _, err := Discover(filepath.Join(fixtureRoot(), "does-not-exist"), config.Default().Scan); err == nil {
		t.Fatal("missing target should return an error")
	}
}

func TestDiscoverRespectsExcludeAndSizeLimits(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "bad.js"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "ok.py"), []byte("x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "large.py"), []byte(strings.Repeat("x", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Scan
	cfg.MaxFileSizeBytes = 128
	files, err := Discover(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Rel != "src/ok.py" {
		t.Fatalf("unexpected files: %+v", files)
	}
}
