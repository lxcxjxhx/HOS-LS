package harness

import (
	"context"
	"fmt"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/audit"
	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
)

// NewBuiltinRegistry registers the complete built-in tool set used by harness
// runs and `harness tools`. Resume reconstructs the same registry from config.
func NewBuiltinRegistry(cfg config.Config, prov provider.Provider) *Registry {
	reg := NewScanRegistry(cfg.Scan, cfg.Harness.AllowedRoots)
	if err := reg.Register(newAuditToolSpec(cfg, prov)); err != nil {
		panic(err)
	}
	return reg
}

func newAuditToolSpec(cfg config.Config, prov provider.Provider) ToolSpec {
	return ToolSpec{
		Name:        "audit_review",
		Description: "Run unit-review or diff-review with deterministic candidates and optional independent AI verification.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":   map[string]any{"type": "string", "description": "file or directory inside allowed roots"},
				"workflow": map[string]any{"type": "string", "enum": []any{"unit-review", "diff-review"}},
				"baseline": map[string]any{"type": "string", "description": "baseline JSON inside allowed roots"},
				"use_ai":   map[string]any{"type": "boolean", "description": "run independent AI verification"},
				"sast": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
						"enum": []any{"semgrep", "bandit", "codeql"},
					},
				},
			},
			"required":             []any{"target", "workflow"},
			"additionalProperties": false,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			target, _ := args["target"].(string)
			resolvedTarget, err := ResolveTargetWithinRoots(target, cfg.Harness.AllowedRoots)
			if err != nil {
				return nil, err
			}
			workflow, _ := args["workflow"].(string)
			if workflow == "" {
				workflow = cfg.Audit.Workflow
			}
			baseline, _ := args["baseline"].(string)
			if strings.TrimSpace(baseline) != "" {
				baseline, err = ResolveTargetWithinRoots(baseline, cfg.Harness.AllowedRoots)
				if err != nil {
					return nil, fmt.Errorf("baseline: %w", err)
				}
			}
			tools, err := sastToolsFromArgs(args["sast"])
			if err != nil {
				return nil, err
			}
			useAI, _ := args["use_ai"].(bool)
			var callProvider provider.Provider
			if useAI {
				if prov == nil {
					return nil, fmt.Errorf("audit_review: use_ai requires a configured provider")
				}
				callProvider = prov
			}
			engine := audit.New(callProvider, cfg.Scan, cfg.Audit)
			return engine.Run(ctx, audit.Options{
				Target: resolvedTarget, Workflow: workflow, BaselinePath: baseline,
				Model: cfg.AI.Model, MaxTokens: cfg.AI.MaxTokens, Temperature: cfg.AI.Temperature,
				SASTTools: tools,
			})
		},
	}
}

func sastToolsFromArgs(value any) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	var raw []string
	switch typed := value.(type) {
	case []string:
		raw = typed
	case []any:
		raw = make([]string, 0, len(typed))
		for _, item := range typed {
			name, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("sast entries must be strings")
			}
			raw = append(raw, name)
		}
	default:
		return nil, fmt.Errorf("sast must be an array of strings")
	}
	tools := make([]string, 0, len(raw))
	for _, item := range raw {
		tool := strings.ToLower(strings.TrimSpace(item))
		if tool == "" {
			continue
		}
		switch tool {
		case "semgrep", "bandit", "codeql":
			tools = append(tools, tool)
		default:
			return nil, fmt.Errorf("unsupported SAST tool %q", tool)
		}
	}
	return tools, nil
}
