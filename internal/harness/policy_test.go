package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveTargetWithinRoots(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "repo", "app.py")
	if err := os.WriteFile(target, []byte("x=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveTargetWithinRoots(target, []string{root})
	if err != nil {
		t.Fatalf("allowed target rejected: %v", err)
	}
	if resolved == "" {
		t.Fatal("empty resolved path")
	}
	if _, err := ResolveTargetWithinRoots(root, nil); err != nil {
		t.Fatalf("empty roots should allow target: %v", err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside-secret")
	if _, err := ResolveTargetWithinRoots(outside, []string{root}); err == nil || !strings.Contains(err.Error(), "outside allowed roots") {
		t.Fatalf("outside target should be rejected, got %v", err)
	}
	traversal := filepath.Join(root, "repo", "..", "..", "outside-secret")
	if _, err := ResolveTargetWithinRoots(traversal, []string{root}); err == nil {
		t.Fatal("traversal target should be rejected")
	}
	if _, err := ResolveTargetWithinRoots("   ", nil); err == nil {
		t.Fatal("empty target should be rejected")
	}
}
