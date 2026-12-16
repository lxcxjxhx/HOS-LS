package sast

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

const sampleSARIF = `{
  "version": "2.1.0",
  "runs": [{
    "results": [{
      "ruleId": "rule-1",
      "level": "error",
      "message": {"text": "SQL injection"},
      "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "src/app.py"},
        "region": {"startLine": 3, "startColumn": 5}
      }}]
    }]
  }]
}`

func TestAdapterNotRunAndUnsupported(t *testing.T) {
	adapter := &Adapter{
		LookPath:   func(string) (string, error) { return "", errors.New("not found") },
		RunCommand: func(context.Context, string, []string, string) ([]byte, []byte, int, error) { return nil, nil, 0, nil },
	}
	result := adapter.Run(context.Background(), ToolSemgrep, "src")
	if result.Status != StatusNotRun || result.Error == "" || result.Findings == nil {
		t.Fatalf("unexpected not_run result: %+v", result)
	}
	result = adapter.Run(context.Background(), "unknown", "src")
	if result.Status != StatusToolError || !strings.Contains(result.Error, "unsupported") {
		t.Fatalf("unexpected unsupported result: %+v", result)
	}
}

func TestSemgrepAdapterParsesSARIF(t *testing.T) {
	adapter := &Adapter{
		LookPath: func(string) (string, error) { return "semgrep", nil },
		RunCommand: func(_ context.Context, name string, args []string, _ string) ([]byte, []byte, int, error) {
			if name != "semgrep" || !strings.Contains(strings.Join(args, " "), "--sarif") || args[len(args)-1] != "src" {
				t.Fatalf("unexpected command: %s %v", name, args)
			}
			return []byte(sampleSARIF), nil, 0, nil
		},
	}
	result := adapter.Run(context.Background(), ToolSemgrep, "src")
	if result.Status != StatusCompleted || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	finding := result.Findings[0]
	if finding.RuleID != "semgrep:rule-1" || finding.Status != "needs_validation" || finding.Severity != "high" {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	if finding.Location.File != "src/app.py" || finding.Location.Line != 3 || finding.Location.Column != 5 {
		t.Fatalf("unexpected location: %+v", finding.Location)
	}
	if err := finding.Validate(); err != nil {
		t.Fatalf("invalid finding: %v", err)
	}
}

func TestBanditAdapterParsesJSON(t *testing.T) {
	output, _ := json.Marshal(map[string]any{
		"results": []map[string]any{{
			"filename": "src/app.py", "line_number": 7, "test_id": "B602",
			"issue_severity": "HIGH", "issue_confidence": "MEDIUM",
			"issue_text": "subprocess call with shell=True", "code": "subprocess.call(cmd, shell=True)",
		}},
	})
	adapter := &Adapter{
		LookPath: func(string) (string, error) { return "bandit", nil },
		RunCommand: func(_ context.Context, _ string, args []string, _ string) ([]byte, []byte, int, error) {
			if !strings.Contains(strings.Join(args, " "), "-f json") {
				t.Fatalf("unexpected bandit args: %v", args)
			}
			return output, nil, 1, nil
		},
	}
	result := adapter.Run(context.Background(), ToolBandit, "src")
	if result.Status != StatusCompleted || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	finding := result.Findings[0]
	if finding.RuleID != "bandit:B602" || finding.Confidence != 0.7 || finding.Location.Line != 7 {
		t.Fatalf("unexpected finding: %+v", finding)
	}
}

func TestCodeQLAdapterWritesSARIF(t *testing.T) {
	adapter := &Adapter{
		LookPath: func(string) (string, error) { return "codeql", nil },
		RunCommand: func(_ context.Context, _ string, args []string, _ string) ([]byte, []byte, int, error) {
			if len(args) < 3 || args[0] != "database" || args[1] != "analyze" {
				t.Fatalf("unexpected codeql args: %v", args)
			}
			for _, arg := range args {
				if strings.HasPrefix(arg, "--output=") {
					return nil, nil, 0, os.WriteFile(strings.TrimPrefix(arg, "--output="), []byte(sampleSARIF), 0o600)
				}
			}
			t.Fatal("missing --output argument")
			return nil, nil, 0, nil
		},
	}
	result := adapter.Run(context.Background(), ToolCodeQL, "db")
	if result.Status != StatusCompleted || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Findings[0].RuleID != "codeql:rule-1" {
		t.Fatalf("unexpected finding: %+v", result.Findings[0])
	}
}

func TestAdapterErrors(t *testing.T) {
	adapter := &Adapter{
		LookPath: func(string) (string, error) { return "semgrep", nil },
		RunCommand: func(context.Context, string, []string, string) ([]byte, []byte, int, error) {
			return []byte("not-json"), []byte("bad output"), 2, nil
		},
	}
	result := adapter.Run(context.Background(), ToolSemgrep, "src")
	if result.Status != StatusToolError || !strings.Contains(result.Error, "parse") {
		t.Fatalf("invalid output should be tool_error: %+v", result)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	adapter = &Adapter{
		LookPath: func(string) (string, error) { return "semgrep", nil },
		RunCommand: func(ctx context.Context, _ string, _ []string, _ string) ([]byte, []byte, int, error) {
			return nil, nil, 1, ctx.Err()
		},
	}
	result = adapter.Run(cancelled, ToolSemgrep, "src")
	if result.Status != StatusToolError || !strings.Contains(result.Error, "context canceled") {
		t.Fatalf("cancelled run should be tool_error: %+v", result)
	}
}
