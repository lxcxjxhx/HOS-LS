// Package config loads the strict YAML configuration for the Go harness.
package config

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Scan    ScanConfig    `yaml:"scan"`
	AI      AIConfig      `yaml:"ai"`
	Audit   AuditConfig   `yaml:"audit"`
	Harness HarnessConfig `yaml:"harness"`
	Report  ReportConfig  `yaml:"report"`
}

type ScanConfig struct {
	MaxWorkers       int      `yaml:"max_workers"`
	MaxFileSizeBytes int64    `yaml:"max_file_size_bytes"`
	TimeoutSeconds   int      `yaml:"timeout_seconds"`
	IncludePatterns  []string `yaml:"include_patterns"`
	ExcludePatterns  []string `yaml:"exclude_patterns"`
	StaticOnly       bool     `yaml:"static_only"`
}

type AIConfig struct {
	Provider       string  `yaml:"provider"`
	Model          string  `yaml:"model"`
	BaseURL        string  `yaml:"base_url"`
	APIKey         string  `yaml:"-"`
	MaxTokens      int     `yaml:"max_tokens"`
	Temperature    float64 `yaml:"temperature"`
	TimeoutSeconds int     `yaml:"timeout_seconds"`
}

type AuditConfig struct {
	Workflow           string `yaml:"workflow"`
	MaxUnits           int    `yaml:"max_units"`
	MaxTokens          int    `yaml:"max_tokens"`
	MaxDurationSeconds int    `yaml:"max_duration_seconds"`
}

type HarnessConfig struct {
	Dir          string   `yaml:"dir"`
	AllowedRoots []string `yaml:"allowed_roots"`
}

type ReportConfig struct {
	Format string `yaml:"format"`
	Output string `yaml:"output"`
}

func Default() Config {
	return Config{
		Scan: ScanConfig{
			MaxWorkers:       4,
			MaxFileSizeBytes: 10 * 1024 * 1024,
			TimeoutSeconds:   300,
			IncludePatterns:  []string{"*.py", "*.js", "*.ts", "*.java", "*.go", "*.c", "*.cpp", "*.h"},
			ExcludePatterns:  []string{".git/**", ".venv/**", "venv/**", "node_modules/**", "__pycache__/**", "dist/**", "build/**"},
		},
		AI: AIConfig{
			Provider:       "openai",
			Model:          "unset",
			MaxTokens:      8192,
			Temperature:    0.0,
			TimeoutSeconds: 180,
		},
		Audit: AuditConfig{
			Workflow:           "unit-review",
			MaxUnits:           200,
			MaxTokens:          0,
			MaxDurationSeconds: 0,
		},
		Harness: HarnessConfig{Dir: ".hos-ls/runs"},
		Report:  ReportConfig{Format: "json", Output: ""},
	}
}

// ResolvePath follows explicit path, then HOS_LS_CONFIG_PATH. During the
// legacy Python coexistence period v1 does not auto-load ./hos-ls.yaml
// (that file belongs to the legacy schema); the cutover phase may enable it.
func ResolvePath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if env := strings.TrimSpace(os.Getenv("HOS_LS_CONFIG_PATH")); env != "" {
		return env
	}
	return ""
}

// Load decodes strict YAML (unknown keys are errors), applies environment
// overrides and validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	resolved := ResolvePath(path)
	if resolved != "" {
		data, err := os.ReadFile(resolved)
		if err != nil {
			return cfg, fmt.Errorf("read config %s: %w", resolved, err)
		}
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("parse config %s: %w", resolved, err)
		}
	}
	applyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("HOS_LS_AI_API_KEY")); v != "" {
		cfg.AI.APIKey = v
	}
	if v := strings.TrimSpace(os.Getenv("HOS_LS_AI_PROVIDER")); v != "" {
		cfg.AI.Provider = v
	}
	if v := strings.TrimSpace(os.Getenv("HOS_LS_AI_MODEL")); v != "" {
		cfg.AI.Model = v
	}
	if v := strings.TrimSpace(os.Getenv("HOS_LS_AI_BASE_URL")); v != "" {
		cfg.AI.BaseURL = v
	}
	if v := strings.TrimSpace(os.Getenv("HOS_LS_HARNESS_DIR")); v != "" {
		cfg.Harness.Dir = v
	}
	if v := strings.TrimSpace(os.Getenv("HOS_LS_HARNESS_ALLOWED_ROOTS")); v != "" {
		switch {
		case strings.Contains(v, string(os.PathListSeparator)):
			for _, part := range strings.Split(v, string(os.PathListSeparator)) {
				if part = strings.TrimSpace(part); part != "" {
					cfg.Harness.AllowedRoots = append(cfg.Harness.AllowedRoots, part)
				}
			}
		default:
			cfg.Harness.AllowedRoots = []string{v}
		}
	}
}

func (c Config) Validate() error {
	if c.Scan.MaxWorkers < 1 || c.Scan.MaxWorkers > 64 {
		return fmt.Errorf("scan.max_workers must be within [1,64]")
	}
	if c.Scan.MaxFileSizeBytes <= 0 {
		return fmt.Errorf("scan.max_file_size_bytes must be positive")
	}
	if c.Scan.TimeoutSeconds <= 0 {
		return fmt.Errorf("scan.timeout_seconds must be positive")
	}
	if c.AI.Provider == "" {
		return fmt.Errorf("ai.provider is required")
	}
	if c.AI.Model == "" {
		return fmt.Errorf("ai.model is required")
	}
	if c.AI.MaxTokens <= 0 {
		return fmt.Errorf("ai.max_tokens must be positive")
	}
	if c.AI.Temperature < 0 || c.AI.Temperature > 2 {
		return fmt.Errorf("ai.temperature must be within [0,2]")
	}
	if c.AI.TimeoutSeconds <= 0 {
		return fmt.Errorf("ai.timeout_seconds must be positive")
	}
	if c.AI.BaseURL != "" {
		parsed, err := url.Parse(c.AI.BaseURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("ai.base_url must be an http(s) URL")
		}
	}
	switch c.Audit.Workflow {
	case "", "diff-review", "unit-review":
	default:
		return fmt.Errorf("audit.workflow must be diff-review or unit-review")
	}
	if c.Audit.MaxUnits < 1 {
		return fmt.Errorf("audit.max_units must be positive")
	}
	if c.Harness.Dir == "" {
		return fmt.Errorf("harness.dir is required")
	}
	switch c.Report.Format {
	case "json", "sarif", "markdown":
	default:
		return fmt.Errorf("report.format must be json, sarif or markdown")
	}
	return nil
}
