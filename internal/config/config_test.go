package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if cfg.Scan.MaxWorkers != 4 || cfg.Harness.Dir == "" || cfg.Report.Format != "json" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadStrictAndEnvOverrides(t *testing.T) {
	t.Setenv("HOS_LS_CONFIG_PATH", "")
	t.Setenv("HOS_LS_AI_API_KEY", "secret-key")
	t.Setenv("HOS_LS_AI_MODEL", "env-model")
	dir := t.TempDir()
	path := filepath.Join(dir, "hos-ls.yaml")
	data := []byte("scan:\n  max_workers: 2\n  static_only: true\nai:\n  provider: openai\n  model: file-model\n  base_url: http://127.0.0.1:9999/v1\nreport:\n  format: sarif\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load valid config: %v", err)
	}
	if cfg.Scan.MaxWorkers != 2 || !cfg.Scan.StaticOnly {
		t.Fatalf("scan overrides not applied: %+v", cfg.Scan)
	}
	if cfg.AI.Model != "env-model" || cfg.AI.APIKey != "secret-key" {
		t.Fatalf("env overrides not applied: %+v", cfg.AI)
	}
	if cfg.Report.Format != "sarif" {
		t.Fatalf("report format not applied: %+v", cfg.Report)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hos-ls.yaml")
	if err := os.WriteFile(path, []byte("scan:\n  not_a_field: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected unknown key error")
	}
	if !strings.Contains(err.Error(), "not_a_field") {
		t.Fatalf("error should mention unknown key, got %v", err)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"workers", func(c *Config) { c.Scan.MaxWorkers = 0 }, "max_workers"},
		{"base_url", func(c *Config) { c.AI.BaseURL = "file:///tmp/x" }, "base_url"},
		{"workflow", func(c *Config) { c.Audit.Workflow = "unknown" }, "workflow"},
		{"format", func(c *Config) { c.Report.Format = "html" }, "report.format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}
