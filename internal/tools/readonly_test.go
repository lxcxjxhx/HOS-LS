package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/harness"
)

func setupReadOnly(t *testing.T) (*harness.Registry, string, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(root, "src", "app.py")
	if err := os.WriteFile(app, []byte("line1\npassword = \"secret-value\"\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "skip.py"), []byte("password = \"ignored\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := harness.NewRegistry()
	if err := RegisterReadOnly(reg, config.Default().Scan, []string{root}); err != nil {
		t.Fatal(err)
	}
	return reg, root, app
}

func TestReadOnlyTools(t *testing.T) {
	reg, root, app := setupReadOnly(t)
	ctx := context.Background()

	list, err := reg.Execute(ctx, "fs_list", map[string]any{"path": root})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := list.(map[string]any)["entries"].([]listEntry)
	if len(entries) < 2 {
		t.Fatalf("unexpected list entries: %+v", entries)
	}

	read, err := reg.Execute(ctx, "fs_read", map[string]any{"path": app, "start_line": 2, "end_line": 2})
	if err != nil {
		t.Fatal(err)
	}
	readMap := read.(map[string]any)
	if !strings.Contains(readMap["content"].(string), "secret-value") || readMap["total_lines"].(int) != 4 {
		t.Fatalf("unexpected read result: %+v", readMap)
	}

	found, err := reg.Execute(ctx, "grep", map[string]any{"pattern": "secret", "path": root, "max_results": 10})
	if err != nil {
		t.Fatal(err)
	}
	matches := found.(map[string]any)["matches"].([]grepMatch)
	if len(matches) != 1 || matches[0].File != "src/app.py" || matches[0].Line != 2 {
		t.Fatalf("unexpected grep matches: %+v", matches)
	}
}

func TestReadOnlyToolsRejectOutOfRootAndBadRanges(t *testing.T) {
	reg, root, app := setupReadOnly(t)
	outside := filepath.Join(filepath.Dir(root), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"outside", "fs_read", map[string]any{"path": outside}},
		{"bad regex", "grep", map[string]any{"pattern": "(", "path": app}},
		{"bad range", "fs_read", map[string]any{"path": app, "start_line": 3, "end_line": 2}},
		{"too many lines", "fs_read", map[string]any{"path": app, "start_line": 1, "end_line": 1000}},
		{"max results", "grep", map[string]any{"pattern": "x", "path": app, "max_results": 9999}},
		{"missing path", "fs_list", map[string]any{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := reg.Execute(ctx, tc.tool, tc.args); err == nil {
				t.Fatalf("expected error for %+v", tc.args)
			}
		})
	}
}
