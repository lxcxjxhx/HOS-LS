package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := invoke("version")
	if code != 0 || !strings.Contains(out, "R00F00SP01") || !strings.Contains(out, "0.0.1-dev") {
		t.Fatalf("version failed: code=%d out=%q", code, out)
	}
	code, out, _ = invoke("help")
	if code != 0 || !strings.Contains(out, "harness") || !strings.Contains(out, "scan") {
		t.Fatalf("help failed: code=%d out=%q", code, out)
	}
}

func TestScanHelpContract(t *testing.T) {
	code, out, errOut := invoke("scan", "--help")
	if code != 0 || !strings.Contains(out+errOut, "--static-only") || !strings.Contains(out+errOut, "--config") {
		t.Fatalf("scan help failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = invoke("scan")
	if code != 2 || !strings.Contains(errOut, "requires a target") {
		t.Fatalf("scan without target: code=%d err=%q", code, errOut)
	}
}

func TestConfigValidate(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "hos-ls.yaml")
	if err := os.WriteFile(validPath, []byte("scan:\n  max_workers: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := invoke("config", "validate", "--config", validPath)
	if code != 0 || !strings.Contains(out, "config OK") {
		t.Fatalf("valid config failed: code=%d out=%q err=%q", code, out, errOut)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("scan:\n  unknown_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = invoke("config", "validate", badPath)
	if code != 1 || !strings.Contains(errOut, "config invalid") {
		t.Fatalf("bad config should fail: code=%d err=%q", code, errOut)
	}
}

func TestHarnessSkeleton(t *testing.T) {
	code, out, _ := invoke("harness", "--help")
	if code != 0 || !strings.Contains(out, "inspect") {
		t.Fatalf("harness help failed: code=%d out=%q", code, out)
	}
	code, _, errOut := invoke("harness", "inspect", "run-1")
	if code != 2 || !strings.Contains(errOut, "P4") {
		t.Fatalf("harness stub failed: code=%d err=%q", code, errOut)
	}
}
