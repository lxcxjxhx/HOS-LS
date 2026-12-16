package deps

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
)

func TestRequirementsScan(t *testing.T) {
	dir := t.TempDir()
	content := "requests==2.31.0\nreqeusts==1.0.0\npycrypto==2.6.1\nflask\n# comment\n-r base.txt\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(dir, config.Default().Scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %+v", findings)
	}
	rules := map[string]bool{}
	for _, finding := range findings {
		if err := finding.Validate(); err != nil {
			t.Fatalf("invalid finding: %v", err)
		}
		if finding.Location.File != "requirements.txt" || finding.Location.Line <= 0 {
			t.Fatalf("bad location: %+v", finding.Location)
		}
		rules[finding.RuleID] = true
	}
	for _, want := range []string{"HOSDEP001", "HOSDEP002", "HOSDEP003"} {
		if !rules[want] {
			t.Fatalf("missing rule %s: %+v", want, findings)
		}
	}
}

func TestPackageJSONScanAndIgnoreNodeModules(t *testing.T) {
	dir := t.TempDir()
	content := `{
  "dependencies": {
    "express": "^4.18.0",
    "exprses": "1.0.0",
    "request": "2.88.2",
    "lodash": "latest"
  },
  "devDependencies": {
    "typescript": "^5.0.0"
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "x", "package.json"), []byte(`{"dependencies":{"reqeusts":"1.0.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(dir, config.Default().Scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (ignored node_modules), got %+v", findings)
	}
	for _, finding := range findings {
		if finding.Location.File != "package.json" {
			t.Fatalf("unexpected file: %+v", finding.Location)
		}
		if finding.RuleID == "HOSDEP001" && finding.Location.Line < 3 {
			t.Fatalf("expected package.json line lookup, got %+v", finding.Location)
		}
	}
}

func TestSafeManifestsNoFindings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\nflask>=2.0,<3.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"express":"^4.18.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(dir, config.Default().Scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("safe manifests produced findings: %+v", findings)
	}
}
