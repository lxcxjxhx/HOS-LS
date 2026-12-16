package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/lxcxjxhx/hos-ls/internal/config"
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
		fmt.Fprintln(fs.Output(), "P1 provides the CLI contract; scan execution is implemented in P2.")
		fs.PrintDefaults()
	}
	configPath := fs.String("config", "", "path to strict hos-ls.yaml")
	_ = fs.Bool("static-only", false, "run only deterministic static rules")
	_ = fs.String("output", "", "write report to PATH")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *configPath != "" {
		if _, err := config.Load(*configPath); err != nil {
			fmt.Fprintf(stderr, "config invalid: %v\n", err)
			return 1
		}
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "scan requires a target path")
		fs.Usage()
		return 2
	}
	fmt.Fprintln(stderr, "scan execution is implemented in P2; run 'hos-ls scan --help' for the P1 contract")
	return 2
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
