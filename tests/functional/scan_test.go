package functional_test

import (
	"path/filepath"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/report"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
)

func TestStaticScanFixtureDirectoryEndToEnd(t *testing.T) {
	fixtures := filepath.Join("..", "fixtures", "v1")
	result, err := scanner.Scan(fixtures, config.Default().Scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) < 8 {
		t.Fatalf("expected at least 8 findings across fixtures, got %d", len(result.Findings))
	}
	for _, finding := range result.Findings {
		if err := finding.Validate(); err != nil {
			t.Fatalf("invalid finding %+v: %v", finding, err)
		}
	}
	data, err := report.Generate(result, "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("empty report")
	}
	if result.Status != "completed" || result.SchemaVersion != domain.SchemaVersion {
		t.Fatalf("unexpected result metadata: %+v", result)
	}
}
