package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/sandbox"
)

func writeSkillFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSkillSearchDiscoversAndReadsNestedPlaybooks(t *testing.T) {
	root := t.TempDir()
	writeSkillFixture(t, root, "skills/demo/SKILL.md", `---
name: demo
description: "Demo skill library"
---

# Demo
`)
	writeSkillFixture(t, root, "skills/demo/Skills/web/offensive-sqli/SKILL.md", `---
name: offensive-sqli
description: "SQL injection testing checklist"
---

# SQL injection fixture

Use bounded requests only.
`)
	writeSkillFixture(t, root, "skills/demo/Skills/active-directory/offensive-netexec/SKILL.md", `---
name: offensive-netexec
description: >
  Network exploitation tool for Active Directory.
  Covers SMB and LDAP.
---

# NetExec fixture
`)

	skills := LoadSkills(root)
	if len(skills) != 1 || skills[0].Name != "demo" || skills[0].Description != "Demo skill library" {
		t.Fatalf("unexpected top-level skills: %+v", skills)
	}
	playbooks := LoadSkillPlaybooks(root)
	if len(playbooks) != 2 {
		t.Fatalf("expected 2 nested playbooks, got %+v", playbooks)
	}
	netexec := findPlaybook(playbooks, "offensive-netexec")
	if netexec == nil || !strings.Contains(netexec.Description, "Network exploitation tool") || !strings.Contains(netexec.Description, "Covers SMB and LDAP.") {
		t.Fatalf("folded description not parsed: %+v", netexec)
	}
	if netexec.Parent != "demo" || netexec.Path != "skills/demo/Skills/active-directory/offensive-netexec/SKILL.md" {
		t.Fatalf("unexpected playbook metadata: %+v", netexec)
	}

	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	if err := SeedDefaults(ctx, store); err != nil {
		t.Fatal(err)
	}
	_ = store.SetSetting(ctx, SettingBeginnerMode, "false", false)
	pol, err := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	pol.LabMode = true
	ec := ToolExecContext{AgentID: "worker", Store: store, Policy: pol, WorkspaceRoot: root}

	out, err := ExecuteTool(ctx, ec, "skill_search", map[string]any{"query": "sqli"})
	if err != nil {
		t.Fatalf("skill_search query: %v", err)
	}
	if !strings.Contains(out, `"name":"offensive-sqli"`) || !strings.Contains(out, "skills/demo/Skills/web/offensive-sqli/SKILL.md") {
		t.Fatalf("nested playbook not found in search: %s", out)
	}

	out, err = ExecuteTool(ctx, ec, "skill_search", map[string]any{"path": "skills/demo/Skills/web/offensive-sqli/SKILL.md"})
	if err != nil {
		t.Fatalf("skill_search read: %v", err)
	}
	if !strings.Contains(out, "SQL injection fixture") || !strings.Contains(out, "Use bounded requests only.") {
		t.Fatalf("skill content not returned: %s", out)
	}

	// Path traversal, symlink escape, and non-SKILL.md files are rejected.
	outside := filepath.Join(t.TempDir(), "outside")
	writeSkillFixture(t, outside, "SKILL.md", "outside secret")
	if err := os.Symlink(filepath.Join(outside, "SKILL.md"), filepath.Join(root, "skills/demo/link.md")); err == nil {
		if _, err := ExecuteTool(ctx, ec, "skill_search", map[string]any{"path": "skills/demo/link.md"}); err == nil {
			t.Fatal("expected symlink escape denial")
		}
	}
	for _, bad := range []string{"skills/../outside/SKILL.md", "../outside/SKILL.md", "skills/demo/LICENSE"} {
		if _, err := ExecuteTool(ctx, ec, "skill_search", map[string]any{"path": bad}); err == nil {
			t.Fatalf("expected path denial for %q", bad)
		}
	}
}

func findPlaybook(list []SkillPlaybook, name string) *SkillPlaybook {
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

func TestClaudeRedCollectionInstalledForAgents(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	skills := LoadSkills(root)
	found := false
	for _, sk := range skills {
		if sk.Name == "claude-red" {
			found = true
			if !strings.Contains(sk.Description, "Claude-Red") {
				t.Fatalf("claude-red description missing attribution: %s", sk.Description)
			}
		}
	}
	if !found {
		t.Fatal("claude-red top-level skill is not installed")
	}
	playbooks := LoadSkillPlaybooks(root)
	var sqli, netexec bool
	for _, pb := range playbooks {
		if pb.Name == "offensive-sqli" && pb.Parent == "claude-red" {
			sqli = true
		}
		if pb.Name == "offensive-netexec" && strings.Contains(pb.Description, "NetExec") {
			netexec = true
		}
	}
	if !sqli || !netexec {
		t.Fatalf("claude-red nested playbooks missing or malformed: total=%d sqli=%v netexec=%v", len(playbooks), sqli, netexec)
	}
	if _, err := os.Stat(filepath.Join(root, "skills/claude-red/LICENSE")); err != nil {
		t.Fatalf("upstream license not installed: %v", err)
	}

	for _, ag := range DefaultAgents() {
		if !containsStr(ag.AllowedTools, "skill_search") {
			t.Fatalf("default agent %q cannot search local skills", ag.ID)
		}
	}
}

func TestReadSkillRejectsTraversalWithoutLeaking(t *testing.T) {
	root := t.TempDir()
	writeSkillFixture(t, root, "skills/demo/SKILL.md", "---\nname: demo\ndescription: demo\n---\n# Demo\n")
	outside := t.TempDir()
	writeSkillFixture(t, outside, "SKILL.md", "---\nname: secret\ndescription: secret\n---\nTOPSECRET\n")
	// A symlinked top-level skill directory must not escape the skills root.
	if err := os.Symlink(outside, filepath.Join(root, "skills/escape")); err == nil {
		if _, err := ReadSkill(root, "skills/escape/SKILL.md", 0, 100); err == nil {
			t.Fatal("expected symlinked skill directory to be rejected")
		}
	}
	res, err := ReadSkill(root, "skills/demo/SKILL.md", 0, 5)
	if err != nil {
		t.Fatalf("valid read failed: %v", err)
	}
	if res.Content != "---\nn" || !res.Truncated || res.NextOffset != 5 || res.TotalChars != len([]rune("---\nname: demo\ndescription: demo\n---\n# Demo\n")) {
		t.Fatalf("unexpected chunked read: %+v", res)
	}
	if _, err := ReadSkill(root, "skills/../../etc/SKILL.md", 0, 100); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected traversal denial, got %v", err)
	}
	if _, err := ReadSkill(root, "/etc/SKILL.md", 0, 100); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected absolute path denial, got %v", err)
	}
}

func TestSkillSearchAuditsDeniedPath(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	if err := SeedDefaults(ctx, store); err != nil {
		t.Fatal(err)
	}
	_ = store.SetSetting(ctx, SettingBeginnerMode, "false", false)
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	pol.LabMode = true
	ec := ToolExecContext{AgentID: "worker", Store: store, Policy: pol, WorkspaceRoot: t.TempDir()}
	_, err := ExecuteTool(ctx, ec, "skill_search", map[string]any{"path": "../outside/SKILL.md"})
	if err == nil {
		t.Fatal("expected denial")
	}
	audit, _ := store.ListAudit(ctx, 20)
	if len(audit) == 0 || audit[0].Tool != "skill_search" || audit[0].Status != "denied" {
		t.Fatalf("expected denied skill_search audit entry, got %+v", audit)
	}
}
