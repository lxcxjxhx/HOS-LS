package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/report"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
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
	case "harness":
		return runHarness(args[1:], stdout, stderr)
	case "config":
		return runConfig(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "HOS-LS — Go harness-first AI code audit tool (R00F00SP01)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage: hos-ls <command> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  version             print version, commit and release code")
	fmt.Fprintln(w, "  scan                scan a target (static/cascade/AI contract planned in P2+)")
	fmt.Fprintln(w, "  harness             inspect/replay/run harness artifacts")
	fmt.Fprintln(w, "  config validate     validate strict YAML configuration")
	fmt.Fprintln(w, "  help                show this help")
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: hos-ls scan [--config PATH] [--static-only] [--output PATH] TARGET")
		fmt.Fprintln(fs.Output(), "")
		fmt.Fprintln(fs.Output(), "Runs deterministic built-in rules against TARGET (file or directory).")
		fs.PrintDefaults()
	}
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to strict hos-ls.yaml")
	fs.StringVar(&configPath, "c", "", "path to strict hos-ls.yaml")
	staticOnly := fs.Bool("static-only", false, "run only deterministic static rules")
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
	formatChoice := *format
	if formatChoice == "" && *output != "" {
		switch strings.ToLower(filepath.Ext(*output)) {
		case ".sarif":
			formatChoice = "sarif"
		case ".md", ".markdown":
			formatChoice = "markdown"
		case ".json":
			formatChoice = "json"
		}
	}
	if formatChoice == "" {
		formatChoice = cfg.Report.Format
	}
	normalizedFormat, err := report.NormalizeFormat(formatChoice)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	result, err := scanner.Scan(fs.Arg(0), cfg.Scan)
	if err != nil {
		fmt.Fprintf(stderr, "scan failed: %v\n", err)
		return 1
	}
	data, err := report.Generate(result, normalizedFormat)
	if err != nil {
		fmt.Fprintf(stderr, "report failed: %v\n", err)
		return 1
	}
	if *output == "" {
		_, _ = stdout.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			fmt.Fprintln(stdout)
		}
		return 0
	}
	if err := os.WriteFile(*output, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return 1
	}
	return 0
}

func runHarness(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: hos-ls harness <command> [options]")
		fmt.Fprintln(stdout, "Planned commands (implemented in P4): inspect RUN_ID, tools, serve")
		return 0
	}
	fmt.Fprintf(stderr, "harness %q is implemented in P4\n", args[0])
	return 2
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
