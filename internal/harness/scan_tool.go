package harness

import (
	"context"
	"fmt"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
)

// NewScanRegistry builds the default harness tool registry for the Go v1
// static scan tool. Path allow-listing is enforced before scanning.
func NewScanRegistry(scanCfg config.ScanConfig, allowedRoots []string) *Registry {
	reg := NewRegistry()
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target": map[string]any{"type": "string", "description": "file or directory to scan"},
		},
		"required":             []any{"target"},
		"additionalProperties": false,
	}
	err := reg.Register(ToolSpec{
		Name:        "security_scan",
		Description: "Run deterministic built-in static security rules against a file or directory.",
		InputSchema: schema,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			target, ok := args["target"].(string)
			if !ok || target == "" {
				return nil, fmt.Errorf("target must be a non-empty string")
			}
			resolved, err := ResolveTargetWithinRoots(target, allowedRoots)
			if err != nil {
				return nil, err
			}
			return scanner.Scan(resolved, scanCfg)
		},
	})
	if err != nil {
		panic(err)
	}
	return reg
}
