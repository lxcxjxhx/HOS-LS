package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/audit"
	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/harness"
	mcpserver "github.com/lxcxjxhx/hos-ls/internal/mcp"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
	"github.com/lxcxjxhx/hos-ls/internal/report"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
	"github.com/lxcxjxhx/hos-ls/internal/skills"
	"github.com/lxcxjxhx/hos-ls/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "hos-ls %s (%s, %s)\n", version.Version, version.Commit, version.ReleaseCode)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "harness":
		return runHarness(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdout, stderr)
	case "skills":
		return runSkills(args[1:], stdout, stderr)
	case "config":
		return runConfig(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "HOS-LS — Go harness-first AI code audit tool (%s / v%s)\n", version.ReleaseCode, version.Version)
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage: hos-ls <command> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  version             print version, commit and release code")
	fmt.Fprintln(w, "  scan                scan a target with deterministic static rules (optional --harness)")
	fmt.Fprintln(w, "  audit               run unit-review/diff-review workflow (optional --ai verification)")
	fmt.Fprintln(w, "  harness             list/inspect/replay/report/resume harness artifacts")
	fmt.Fprintln(w, "  mcp serve           run the MCP stdio server")
	fmt.Fprintln(w, "  skills list         list built-in declarative audit skills")
	fmt.Fprintln(w, "  config validate     validate strict YAML configuration")
	fmt.Fprintln(w, "  help                show this help")
}

func resolveReportFormat(flagValue, output, fallback string) (string, error) {
	choice := flagValue
	if choice == "" && output != "" {
		switch strings.ToLower(filepath.Ext(output)) {
		case ".sarif":
			choice = "sarif"
		case ".md", ".markdown":
			choice = "markdown"
		case ".json":
			choice = "json"
		}
	}
	if choice == "" {
		choice = fallback
	}
	return report.NormalizeFormat(choice)
}

func writeReport(stdout io.Writer, output string, data []byte) error {
	if output != "" {
		return os.WriteFile(output, data, 0o644)
	}
	_, err := stdout.Write(data)
	if err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
		_, err = fmt.Fprintln(stdout)
	}
	return err
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: hos-ls scan [--config PATH] [--static-only] [--output PATH] TARGET")
		fmt.Fprintln(fs.Output(), "")
		fmt.Fprintln(fs.Output(), "Runs deterministic built-in rules against TARGET (file or directory).")
		fmt.Fprintln(fs.Output(), "Use --harness to record an auditable run under the harness directory.")
		fs.PrintDefaults()
	}
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	staticOnly := fs.Bool("static-only", false, "run only deterministic static rules")
	useHarness := fs.Bool("harness", false, "record this scan as a harness run with artifacts")
	harnessDir := fs.String("harness-dir", "", "harness runs directory (default: config harness.dir)")
	format := fs.String("format", "", "report format: json, sarif or markdown")
	output := fs.String("output", "", "write report to PATH")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "scan requires a target path")
		fs.Usage()
		return 2
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	if *staticOnly {
		cfg.Scan.StaticOnly = true
	}
	// P2 only has the deterministic static layer; P3 adds cascade/AI tools.
	normalizedFormat, err := resolveReportFormat(*format, *output, cfg.Report.Format)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	var result domain.ScanResult
	if *useHarness {
		dir := *harnessDir
		if strings.TrimSpace(dir) == "" {
			dir = cfg.Harness.Dir
		}
		registry := harness.NewScanRegistry(cfg.Scan, cfg.Harness.AllowedRoots)
		runner := harness.NewRunner(dir, registry)
		run, err := runner.RunScan(context.Background(), fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "harness scan failed: %v\n", err)
			return 1
		}
		result = run.Result
		fmt.Fprintf(stderr, "[HARNESS] run=%s artifacts=%s\n", run.RunID, run.ArtifactDir)
	} else {
		result, err = scanner.Scan(fs.Arg(0), cfg.Scan)
		if err != nil {
			fmt.Fprintf(stderr, "scan failed: %v\n", err)
			return 1
		}
	}
	data, err := report.Generate(result, normalizedFormat)
	if err != nil {
		fmt.Fprintf(stderr, "report failed: %v\n", err)
		return 1
	}
	if err := writeReport(stdout, *output, data); err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return 1
	}
	return 0
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: hos-ls audit [--workflow unit-review|diff-review] [--baseline PATH] [--ai] TARGET")
		fmt.Fprintln(fs.Output(), "Runs candidate scan + optional independent AI verification under the harness contract.")
		fs.PrintDefaults()
	}
	var configPath, workflow, baselinePath, writeBaseline, format, output, harnessDir, sastList string
	var useAI, useHarness bool
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	fs.StringVar(&workflow, "workflow", "", "audit workflow: unit-review or diff-review")
	fs.StringVar(&baselinePath, "baseline", "", "baseline JSON for diff-review filtering")
	fs.StringVar(&writeBaseline, "write-baseline", "", "write current findings baseline to PATH")
	fs.StringVar(&sastList, "sast", "", "comma-separated external SAST tools: semgrep,bandit,codeql")
	fs.BoolVar(&useAI, "ai", false, "run independent AI verification (requires configured provider)")
	fs.BoolVar(&useHarness, "harness", false, "record the audit as a harness run")
	fs.StringVar(&harnessDir, "harness-dir", "", "harness runs directory (default: config harness.dir)")
	fs.StringVar(&format, "format", "", "report format: json, sarif or markdown")
	fs.StringVar(&output, "output", "", "write report to PATH")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "audit requires a target path")
		fs.Usage()
		return 2
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	if workflow == "" {
		workflow = cfg.Audit.Workflow
	}
	if workflow != "unit-review" && workflow != "diff-review" {
		fmt.Fprintf(stderr, "unsupported audit workflow %q\n", workflow)
		return 1
	}
	if workflow == "diff-review" && baselinePath == "" {
		fmt.Fprintln(stderr, "diff-review requires --baseline")
		return 1
	}
	normalizedFormat, err := resolveReportFormat(format, output, cfg.Report.Format)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	var prov provider.Provider
	if useAI {
		prov = provider.NewOpenAI(cfg.AI.BaseURL, cfg.AI.APIKey, cfg.AI.Model)
	}
	sastTools := make([]string, 0)
	if strings.TrimSpace(sastList) != "" {
		for _, raw := range strings.Split(sastList, ",") {
			tool := strings.ToLower(strings.TrimSpace(raw))
			if tool == "" {
				continue
			}
			switch tool {
			case "semgrep", "bandit", "codeql":
				sastTools = append(sastTools, tool)
			default:
				fmt.Fprintf(stderr, "unsupported SAST tool %q\n", tool)
				return 1
			}
		}
	}
	engine := audit.New(prov, cfg.Scan, cfg.Audit)
	opts := audit.Options{
		Target: fs.Arg(0), Workflow: workflow, BaselinePath: baselinePath,
		Model: cfg.AI.Model, MaxTokens: cfg.AI.MaxTokens, Temperature: cfg.AI.Temperature,
		SASTTools: sastTools,
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if cfg.AI.TimeoutSeconds > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.AI.TimeoutSeconds)*time.Second)
		defer cancel()
	}
	var result domain.ScanResult
	if useHarness {
		dir := harnessDir
		if strings.TrimSpace(dir) == "" {
			dir = cfg.Harness.Dir
		}
		runner := harness.NewRunner(dir, harness.NewBuiltinRegistry(cfg, prov))
		toolArgs := map[string]any{
			"target": opts.Target, "workflow": opts.Workflow, "use_ai": useAI,
		}
		if baselinePath != "" {
			toolArgs["baseline"] = baselinePath
		}
		if len(opts.SASTTools) > 0 {
			toolArgs["sast"] = opts.SASTTools
		}
		run, err := runner.RunTool(ctx, "audit_review", toolArgs)
		if err != nil {
			fmt.Fprintf(stderr, "harness audit failed: %v\n", err)
			return 1
		}
		result = run.Result
		fmt.Fprintf(stderr, "[HARNESS] run=%s profile=audit artifacts=%s\n", run.RunID, run.ArtifactDir)
	} else {
		result, err = engine.Run(ctx, opts)
		if err != nil {
			fmt.Fprintf(stderr, "audit failed: %v\n", err)
			return 1
		}
	}
	if writeBaseline != "" {
		baseline, err := audit.BuildBaseline(opts.Target, result, cfg.Scan)
		if err != nil {
			fmt.Fprintf(stderr, "build baseline: %v\n", err)
			return 1
		}
		if err := audit.SaveBaseline(writeBaseline, baseline); err != nil {
			fmt.Fprintf(stderr, "write baseline: %v\n", err)
			return 1
		}
	}
	data, err := report.Generate(result, normalizedFormat)
	if err != nil {
		fmt.Fprintf(stderr, "report failed: %v\n", err)
		return 1
	}
	if err := writeReport(stdout, output, data); err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return 1
	}
	return 0
}

func runMCP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: hos-ls mcp serve [--config PATH] [--harness-dir DIR]")
		fmt.Fprintln(stdout, "Runs a stdio MCP server exposing security_scan, audit_review and read-only harness inspection tools.")
		return 0
	}
	if args[0] != "serve" {
		fmt.Fprintf(stderr, "unknown mcp command %q\n", args[0])
		return 2
	}
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, harnessDir string
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	fs.StringVar(&harnessDir, "harness-dir", "", "harness runs directory (default: config harness.dir)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	dir := cfg.Harness.Dir
	if strings.TrimSpace(harnessDir) != "" {
		dir = harnessDir
	}
	if err := mcpserver.RunStdio(context.Background(), cfg, dir); err != nil {
		fmt.Fprintf(stderr, "mcp server failed: %v\n", err)
		return 1
	}
	return 0
}

func runSkills(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: hos-ls skills list")
		return 0
	}
	if args[0] != "list" {
		fmt.Fprintf(stderr, "unknown skills command %q\n", args[0])
		return 2
	}
	builtin, err := skills.Builtin()
	if err != nil {
		fmt.Fprintf(stderr, "load skills: %v\n", err)
		return 1
	}
	encoded, _ := json.MarshalIndent(map[string]any{
		"schema_version": "1",
		"skills":         builtin,
	}, "", "  ")
	fmt.Fprintln(stdout, string(encoded))
	return 0
}

func runHarness(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: hos-ls harness <command> [options]")
		fmt.Fprintln(stdout, "Commands: tools, list, inspect RUN_ID, replay RUN_ID, report RUN_ID, resume RUN_ID")
		return 0
	}
	switch args[0] {
	case "tools":
		fs := flag.NewFlagSet("harness tools", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var configPath string
		fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
		fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		cfg, err := config.Load(configPath)
		if err != nil {
			fmt.Fprintf(stderr, "config invalid: %v\n", err)
			return 1
		}
		tools := harness.NewBuiltinRegistry(cfg, nil).List()
		encoded, _ := json.MarshalIndent(map[string]any{
			"schema_version": harness.SchemaVersion,
			"tools":          tools,
		}, "", "  ")
		fmt.Fprintln(stdout, string(encoded))
		return 0
	case "list":
		return runHarnessList(args[1:], stdout, stderr)
	case "inspect", "replay", "report", "resume":
		return runHarnessRun(args[0], args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown harness command %q\n", args[0])
		return 2
	}
}

func runHarnessList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("harness list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, harnessDir string
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	fs.StringVar(&harnessDir, "harness-dir", "", "harness runs directory (default: config harness.dir)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: hos-ls harness list [--config PATH] [--harness-dir DIR]")
		return 2
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	dir := cfg.Harness.Dir
	if strings.TrimSpace(harnessDir) != "" {
		dir = harnessDir
	}
	runs, err := harness.NewRunner(dir, nil).List()
	if err != nil {
		fmt.Fprintf(stderr, "harness list failed: %v\n", err)
		return 1
	}
	encoded, _ := json.MarshalIndent(map[string]any{
		"schema_version": harness.SchemaVersion,
		"runs":           runs,
	}, "", "  ")
	fmt.Fprintln(stdout, string(encoded))
	return 0
}

func runHarnessRun(command string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("harness "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, harnessDir, format, output string
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	fs.StringVar(&harnessDir, "harness-dir", "", "harness runs directory (default: config harness.dir)")
	fs.StringVar(&format, "format", "", "report format for report: json, sarif or markdown")
	fs.StringVar(&output, "output", "", "write report to PATH for report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: hos-ls harness %s [--config PATH] [--harness-dir DIR] RUN_ID\n", command)
		return 2
	}
	runID := fs.Arg(0)
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	dir := cfg.Harness.Dir
	if strings.TrimSpace(harnessDir) != "" {
		dir = harnessDir
	}
	prov := provider.NewOpenAI(cfg.AI.BaseURL, cfg.AI.APIKey, cfg.AI.Model)
	runner := harness.NewRunner(dir, harness.NewBuiltinRegistry(cfg, prov))
	if command == "inspect" {
		snapshot, err := runner.Inspect(runID)
		if err != nil {
			fmt.Fprintf(stderr, "harness inspect failed: %v\n", err)
			return 1
		}
		encoded, _ := json.MarshalIndent(snapshot, "", "  ")
		fmt.Fprintln(stdout, string(encoded))
		return 0
	}
	if command == "replay" {
		replay, err := runner.Replay(runID)
		if err != nil {
			fmt.Fprintf(stderr, "harness replay failed: %v\n", err)
			return 1
		}
		encoded, _ := json.MarshalIndent(replay, "", "  ")
		fmt.Fprintln(stdout, string(encoded))
		return 0
	}
	if command == "report" {
		result, err := runner.Result(runID)
		if err != nil {
			fmt.Fprintf(stderr, "harness report failed: %v\n", err)
			return 1
		}
		normalizedFormat, err := resolveReportFormat(format, output, cfg.Report.Format)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		data, err := report.Generate(result, normalizedFormat)
		if err != nil {
			fmt.Fprintf(stderr, "report failed: %v\n", err)
			return 1
		}
		if err := writeReport(stdout, output, data); err != nil {
			fmt.Fprintf(stderr, "write report: %v\n", err)
			return 1
		}
		return 0
	}
	run, err := runner.Resume(context.Background(), runID)
	if err != nil {
		fmt.Fprintf(stderr, "harness resume failed: %v\n", err)
		return 1
	}
	encoded, _ := json.MarshalIndent(map[string]any{
		"run_id":    run.RunID,
		"status":    run.Manifest.Status,
		"resumed":   run.Resumed,
		"findings":  len(run.Result.Findings),
		"artifacts": run.ArtifactDir,
	}, "", "  ")
	fmt.Fprintln(stdout, string(encoded))
	return 0
}

func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: hos-ls config validate [--config PATH] [PATH]")
		return 0
	}
	if args[0] != "validate" {
		fmt.Fprintf(stderr, "unknown config command %q\n", args[0])
		return 2
	}
	fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if configPath == "" && fs.NArg() > 0 {
		configPath = fs.Arg(0)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "config OK (provider=%s model=%s report=%s)\n",
		cfg.AI.Provider, cfg.AI.Model, cfg.Report.Format)
	return 0
}
