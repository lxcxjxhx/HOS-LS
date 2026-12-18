// Package mcp exposes the controlled HOS-LS tools over an MCP stdio server
// using the official Go SDK. Tool handlers never print to stdout; all protocol
// I/O is owned by the SDK transport.
package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/harness"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
	"github.com/lxcxjxhx/hos-ls/internal/version"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type ScanInput struct {
	Target string `json:"target" jsonschema:"file or directory inside allowed roots"`
}

type AuditInput struct {
	Target   string   `json:"target" jsonschema:"file or directory inside allowed roots"`
	Workflow string   `json:"workflow" jsonschema:"unit-review or diff-review"`
	Baseline string   `json:"baseline,omitempty" jsonschema:"optional baseline JSON inside allowed roots"`
	UseAI    bool     `json:"use_ai,omitempty" jsonschema:"run independent AI verification"`
	SAST     []string `json:"sast,omitempty" jsonschema:"optional external SAST tools: semgrep, bandit, codeql"`
}

type InspectInput struct {
	RunID string `json:"run_id" jsonschema:"harness run identifier"`
}

type ListInput struct{}

type ReplayInput struct {
	RunID string `json:"run_id" jsonschema:"harness run identifier"`
}

type ListOutput struct {
	SchemaVersion string               `json:"schema_version"`
	Runs          []harness.RunSummary `json:"runs"`
}

type RunOutput struct {
	RunID       string            `json:"run_id"`
	ArtifactDir string            `json:"artifact_dir"`
	Status      string            `json:"status"`
	Result      domain.ScanResult `json:"result"`
}

type Server struct {
	cfg config.Config
	dir string
}

func NewServer(cfg config.Config, dir string) *sdk.Server {
	if strings.TrimSpace(dir) == "" {
		dir = cfg.Harness.Dir
	}
	s := &Server{cfg: cfg, dir: dir}
	server := sdk.NewServer(&sdk.Implementation{Name: "hos-ls", Version: version.Version}, nil)
	sdk.AddTool(server, &sdk.Tool{
		Name:        "security_scan",
		Description: "Run deterministic built-in static rules against a target inside allowed roots and persist a harness run.",
	}, s.handleScan)
	sdk.AddTool(server, &sdk.Tool{
		Name:        "audit_review",
		Description: "Run unit-review or diff-review workflow with optional independent AI verification.",
	}, s.handleAudit)
	sdk.AddTool(server, &sdk.Tool{
		Name:        "harness_inspect",
		Description: "Read and verify harness run artifacts without modifying them.",
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	}, s.handleInspect)
	sdk.AddTool(server, &sdk.Tool{
		Name:        "harness_list",
		Description: "List harness runs with integrity status without modifying artifacts.",
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	}, s.handleList)
	sdk.AddTool(server, &sdk.Tool{
		Name:        "harness_replay",
		Description: "Return the verified event stream of a harness run without executing tools.",
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	}, s.handleReplay)
	sdk.AddTool(server, &sdk.Tool{
		Name:        "harness_result",
		Description: "Return the verified result of a completed harness run without executing tools.",
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	}, s.handleResult)
	return server
}

func boolPtr(value bool) *bool { return &value }

func RunStdio(ctx context.Context, cfg config.Config, dir string) error {
	return NewServer(cfg, dir).Run(ctx, &sdk.StdioTransport{})
}

func (s *Server) handleScan(ctx context.Context, _ *sdk.CallToolRequest, input ScanInput) (*sdk.CallToolResult, RunOutput, error) {
	resolved, err := harness.ResolveTargetWithinRoots(input.Target, s.cfg.Harness.AllowedRoots)
	if err != nil {
		return nil, RunOutput{}, err
	}
	registry := harness.NewScanRegistry(s.cfg.Scan, s.cfg.Harness.AllowedRoots)
	run, err := harness.NewRunner(s.dir, registry).RunScan(ctx, resolved)
	if err != nil {
		return nil, RunOutput{}, err
	}
	return nil, RunOutput{RunID: run.RunID, ArtifactDir: run.ArtifactDir, Status: run.Manifest.Status, Result: run.Result}, nil
}

func (s *Server) handleAudit(ctx context.Context, _ *sdk.CallToolRequest, input AuditInput) (*sdk.CallToolResult, RunOutput, error) {
	workflow := input.Workflow
	if workflow == "" {
		workflow = s.cfg.Audit.Workflow
	}
	if workflow != "unit-review" && workflow != "diff-review" {
		return nil, RunOutput{}, fmt.Errorf("unsupported audit workflow %q", workflow)
	}
	resolvedTarget, err := harness.ResolveTargetWithinRoots(input.Target, s.cfg.Harness.AllowedRoots)
	if err != nil {
		return nil, RunOutput{}, err
	}
	baseline := ""
	if strings.TrimSpace(input.Baseline) != "" {
		baseline, err = harness.ResolveTargetWithinRoots(input.Baseline, s.cfg.Harness.AllowedRoots)
		if err != nil {
			return nil, RunOutput{}, fmt.Errorf("baseline: %w", err)
		}
	}
	if workflow == "diff-review" && baseline == "" {
		return nil, RunOutput{}, fmt.Errorf("diff-review requires baseline")
	}
	if s.cfg.AI.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(s.cfg.AI.TimeoutSeconds)*time.Second)
		defer cancel()
	}
	prov := provider.NewOpenAI(s.cfg.AI.BaseURL, s.cfg.AI.APIKey, s.cfg.AI.Model)
	reg := harness.NewBuiltinRegistry(s.cfg, prov)
	toolArgs := map[string]any{
		"target": resolvedTarget, "workflow": workflow, "use_ai": input.UseAI,
	}
	if baseline != "" {
		toolArgs["baseline"] = baseline
	}
	if len(input.SAST) > 0 {
		toolArgs["sast"] = input.SAST
	}
	run, err := harness.NewRunner(s.dir, reg).RunTool(ctx, "audit_review", toolArgs)
	if err != nil {
		return nil, RunOutput{}, err
	}
	return nil, RunOutput{RunID: run.RunID, ArtifactDir: run.ArtifactDir, Status: run.Manifest.Status, Result: run.Result}, nil
}

func (s *Server) handleInspect(_ context.Context, _ *sdk.CallToolRequest, input InspectInput) (*sdk.CallToolResult, harness.Snapshot, error) {
	snapshot, err := harness.NewRunner(s.dir, nil).Inspect(input.RunID)
	if err != nil {
		return nil, harness.Snapshot{}, err
	}
	return nil, snapshot, nil
}

func (s *Server) handleList(_ context.Context, _ *sdk.CallToolRequest, _ ListInput) (*sdk.CallToolResult, ListOutput, error) {
	runs, err := harness.NewRunner(s.dir, nil).List()
	if err != nil {
		return nil, ListOutput{}, err
	}
	return nil, ListOutput{SchemaVersion: harness.SchemaVersion, Runs: runs}, nil
}

func (s *Server) handleReplay(_ context.Context, _ *sdk.CallToolRequest, input ReplayInput) (*sdk.CallToolResult, harness.Replay, error) {
	replay, err := harness.NewRunner(s.dir, nil).Replay(input.RunID)
	if err != nil {
		return nil, harness.Replay{}, err
	}
	return nil, replay, nil
}

func (s *Server) handleResult(_ context.Context, _ *sdk.CallToolRequest, input InspectInput) (*sdk.CallToolResult, domain.ScanResult, error) {
	result, err := harness.NewRunner(s.dir, nil).Result(input.RunID)
	if err != nil {
		return nil, domain.ScanResult{}, err
	}
	return nil, result, nil
}
