package harness

import (
	"context"
	"strings"
	"testing"
)

func TestRegistryClosedSchema(t *testing.T) {
	reg := NewRegistry()
	err := reg.Register(ToolSpec{
		Name:        "echo",
		Description: "echo arguments",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"text": map[string]any{"type": "string"},
				"mode": map[string]any{"type": "string", "enum": []any{"a", "b"}},
			},
			"required":             []any{"text"},
			"additionalProperties": false,
		},
		Handler: func(_ context.Context, args map[string]any) (any, error) {
			return args["text"], nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(ToolSpec{Name: "echo", Description: "duplicate", InputSchema: map[string]any{"type": "object"}, Handler: func(context.Context, map[string]any) (any, error) { return nil, nil }}); err == nil {
		t.Fatal("duplicate tool should be rejected")
	}
	got, err := reg.Execute(context.Background(), "echo", map[string]any{"text": "hi"})
	if err != nil || got != "hi" {
		t.Fatalf("execute echo: got %v err %v", got, err)
	}
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"missing", map[string]any{}, "missing required argument"},
		{"unexpected", map[string]any{"text": "hi", "extra": true}, "unexpected argument"},
		{"wrong type", map[string]any{"text": 1}, "must be string"},
		{"bad enum", map[string]any{"text": "hi", "mode": "c"}, "unsupported value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := reg.Execute(context.Background(), "echo", tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
	if _, err := reg.Execute(context.Background(), "missing_tool", map[string]any{}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("unknown tool should fail: %v", err)
	}
}
