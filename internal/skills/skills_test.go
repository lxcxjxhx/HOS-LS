package skills

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinSkills(t *testing.T) {
	list, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "security-audit" {
		t.Fatalf("unexpected builtin skills: %+v", list)
	}
	skill := list[0]
	if len(skill.AllowedTools) != 3 || skill.AllowedTools[0] != "security_scan" {
		t.Fatalf("unexpected allowed tools: %+v", skill.AllowedTools)
	}
	if len(skill.Schema) == 0 || !json.Valid(skill.Schema) {
		t.Fatalf("missing or invalid schema: %q", skill.Schema)
	}
	if !strings.Contains(skill.Body, "Never run arbitrary shell commands") {
		t.Fatalf("missing safety instruction in skill body")
	}
}

func TestParseAndValidation(t *testing.T) {
	valid := "---\nname: test-skill\ndescription: test\ntools-unknown: x\n---\nbody\n"
	if _, err := parse(valid); err == nil || !strings.Contains(err.Error(), "unknown frontmatter") {
		t.Fatalf("unknown frontmatter key should fail, got %v", err)
	}
	good := "---\nname: test-skill\ndescription: test\nversion: \"2\"\nallowed-tools: a, b\n---\n# Body\n"
	skill, err := parse(good)
	if err != nil {
		t.Fatal(err)
	}
	if skill.Name != "test-skill" || skill.Version != "2" || len(skill.AllowedTools) != 2 {
		t.Fatalf("unexpected skill: %+v", skill)
	}
	for _, bad := range []string{
		"no frontmatter",
		"---\nname: test\ndescription: x\n",
		"---\nname: Bad_Name\ndescription: x\n---\nbody",
		"---\nname: test\ndescription: x\n---\n",
	} {
		if _, err := parse(bad); err == nil {
			t.Fatalf("invalid skill should fail: %q", bad)
		}
	}
}

func TestLoadDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "custom-skill")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := "---\nname: custom-skill\ndescription: custom\nallowed-tools: security_scan\n---\nDo not execute target code.\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	skill, err := LoadDir(root, "custom-skill")
	if err != nil {
		t.Fatal(err)
	}
	if skill.Name != "custom-skill" || len(skill.AllowedTools) != 1 {
		t.Fatalf("unexpected skill: %+v", skill)
	}
	if _, err := LoadDir(root, "../escape"); err == nil {
		t.Fatal("traversal name should fail")
	}
	if _, err := LoadDir(root, "missing"); err == nil {
		t.Fatal("missing skill should fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(strings.Replace(content, "custom-skill", "other-name", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(root, "custom-skill"); err == nil {
		t.Fatal("name/directory mismatch should fail")
	}
}
