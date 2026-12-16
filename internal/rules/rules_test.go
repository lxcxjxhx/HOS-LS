package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixturePath(name string) string {
	return filepath.Join("..", "..", "tests", "fixtures", "v1", name)
}

func TestBuiltinRulesFireOnFixtures(t *testing.T) {
	cases := []struct {
		file   string
		ruleID string
	}{
		{"sql_injection.py", "HOS001"},
		{"command_injection.py", "HOS002"},
		{"xss.py", "HOS003"},
		{"hardcoded_secrets.py", "HOS004"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			content, err := os.ReadFile(fixturePath(tc.file))
			if err != nil {
				t.Fatal(err)
			}
			findings := Scan(tc.file, string(content))
			if len(findings) == 0 {
				t.Fatalf("expected findings for %s", tc.file)
			}
			found := false
			for _, finding := range findings {
				if finding.RuleID == tc.ruleID {
					found = true
				}
				if err := finding.Validate(); err != nil {
					t.Fatalf("invalid finding: %v", err)
				}
				if len(finding.Evidence) == 0 || finding.Evidence[0].Snippet == "" {
					t.Fatalf("finding missing evidence: %+v", finding)
				}
			}
			if !found {
				t.Fatalf("rule %s did not fire on %s: %+v", tc.ruleID, tc.file, findings)
			}
		})
	}
}

func TestSafeFixtureHasNoFindings(t *testing.T) {
	content, err := os.ReadFile(fixturePath("safe.py"))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan("safe.py", string(content)); len(findings) != 0 {
		t.Fatalf("safe fixture produced findings: %+v", findings)
	}
}

func TestStableFindingIDs(t *testing.T) {
	content := []byte("password = \"secret-value-123\"\n")
	first := Scan("app.py", string(content))
	second := Scan("app.py", string(content))
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("expected one finding, got %d/%d", len(first), len(second))
	}
	if first[0].ID != second[0].ID || !strings.HasPrefix(first[0].ID, "f-hos004-") {
		t.Fatalf("unstable id: %q vs %q", first[0].ID, second[0].ID)
	}
}
