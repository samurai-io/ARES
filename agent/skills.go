package agent

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// SkillEntry summarizes a local skill markdown document in skills/.
type SkillEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Path        string `json:"path"`
	Content     string `json:"content,omitempty"`
}

// SkillPlaybook summarizes a nested SKILL.md bundled inside a top-level skill
// directory (for example skills/claude-red/Skills/web/offensive-sqli/SKILL.md).
type SkillPlaybook struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Path        string `json:"path"`
	Parent      string `json:"parent,omitempty"`
}

// SkillSearchMatch is one result returned by skill_search.
type SkillSearchMatch struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Path        string `json:"path"`
	Parent      string `json:"parent,omitempty"`
}

// SkillReadResult is a bounded chunk of one local skill document.
type SkillReadResult struct {
	Name        string
	Description string
	Path        string
	Content     string
	Offset      int
	TotalChars  int
	NextOffset  int
	Truncated   bool
}

const (
	maxSkillHeadBytes   = 32 * 1024
	defaultSkillLimit   = 15
	maxSkillLimit       = 50
	defaultSkillReadMax = 4000
	maxSkillReadMax     = 5000
)

// resolveSkillsDir returns the active read-only local skills directory. It
// prefers <workspace>/skills, then ARES_SKILLS_DIR, then the bundled image
// path /app/skills when the workspace volume has no skills directory.
func resolveSkillsDir(root string) string {
	dir := filepath.Join(root, "skills")
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir
	}
	for _, candidate := range []string{strings.TrimSpace(os.Getenv("ARES_SKILLS_DIR")), "/app/skills"} {
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return dir
}

// LoadSkills scans skills/*/SKILL.md under root read-only.
func LoadSkills(root string) []SkillEntry {
	dir := resolveSkillsDir(root)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []SkillEntry
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		p := filepath.Join(dir, ent.Name(), "SKILL.md")
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		text := string(data)
		_, desc := parseSkillMetadata(text)
		if desc == "" {
			desc = "Local guidance skill."
		}
		out = append(out, SkillEntry{
			Name:        ent.Name(),
			Description: desc,
			Path:        filepath.ToSlash(filepath.Join("skills", ent.Name(), "SKILL.md")),
			Content:     text,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LoadSkillPlaybooks enumerates nested SKILL.md documents inside each
// top-level skill directory without following symlinks.
func LoadSkillPlaybooks(root string) []SkillPlaybook {
	dir := resolveSkillsDir(root)
	top, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []SkillPlaybook
	for _, ent := range top {
		if !ent.IsDir() {
			continue
		}
		base := filepath.Join(dir, ent.Name())
		_ = filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d == nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() || d.Name() != "SKILL.md" {
				return nil
			}
			rel, err := filepath.Rel(base, path)
			if err != nil || filepath.ToSlash(rel) == "SKILL.md" {
				return nil
			}
			head, err := readSkillHead(path, maxSkillHeadBytes)
			if err != nil {
				return nil
			}
			name, desc := parseSkillMetadata(head)
			if name == "" {
				name = filepath.Base(filepath.Dir(path))
			}
			logical, err := skillLogicalPath(dir, path)
			if err != nil {
				return nil
			}
			out = append(out, SkillPlaybook{
				Name:        name,
				Description: desc,
				Path:        logical,
				Parent:      ent.Name(),
			})
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Path < out[j].Path
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// SearchSkills searches top-level skills and nested playbooks by name or
// description. It does not scan document bodies, keeping searches bounded.
func SearchSkills(root, query string, limit int) []SkillSearchMatch {
	if limit <= 0 {
		limit = defaultSkillLimit
	}
	if limit > maxSkillLimit {
		limit = maxSkillLimit
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var out []SkillSearchMatch
	for _, sk := range LoadSkills(root) {
		if q == "" || strings.Contains(strings.ToLower(sk.Name+" "+sk.Description), q) {
			out = append(out, SkillSearchMatch{Name: sk.Name, Description: truncateRunes(sk.Description, 240), Path: sk.Path})
		}
	}
	for _, pb := range LoadSkillPlaybooks(root) {
		if q == "" || strings.Contains(strings.ToLower(pb.Name+" "+pb.Description), q) {
			out = append(out, SkillSearchMatch{Name: pb.Name, Description: truncateRunes(pb.Description, 240), Path: pb.Path, Parent: pb.Parent})
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ReadSkill loads a single SKILL.md under the active skills directory and
// returns a rune-bounded chunk. Path traversal, symlink escape, non-SKILL.md
// files, and unreadable targets are rejected.
func ReadSkill(root, requestedPath string, offset, maxChars int) (SkillReadResult, error) {
	dir := resolveSkillsDir(root)
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return SkillReadResult{}, fmt.Errorf("skill path denied: invalid skills directory")
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		realDir = absDir
	}
	raw := strings.TrimSpace(requestedPath)
	if strings.ContainsRune(raw, '\x00') {
		return SkillReadResult{}, fmt.Errorf("skill path denied: invalid path")
	}
	clean := filepath.ToSlash(raw)
	clean = strings.TrimPrefix(clean, "./")
	if strings.HasPrefix(clean, "skills/") {
		clean = strings.TrimPrefix(clean, "skills/")
	}
	cleanOS := filepath.Clean(filepath.FromSlash(clean))
	if cleanOS == "." || cleanOS == ".." || strings.HasPrefix(cleanOS, ".."+string(os.PathSeparator)) ||
		filepath.IsAbs(cleanOS) || filepath.IsAbs(clean) {
		return SkillReadResult{}, fmt.Errorf("skill path denied: path escapes skills directory")
	}
	if filepath.Base(cleanOS) != "SKILL.md" {
		return SkillReadResult{}, fmt.Errorf("skill path denied: only SKILL.md files may be read")
	}
	candidate := filepath.Join(realDir, cleanOS)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return SkillReadResult{}, fmt.Errorf("skill not found: %s", requestedPath)
	}
	rel, err := filepath.Rel(realDir, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return SkillReadResult{}, fmt.Errorf("skill path denied: symlink escapes skills directory")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return SkillReadResult{}, fmt.Errorf("skill path denied: not a regular file")
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return SkillReadResult{}, fmt.Errorf("skill read failed: %w", err)
	}
	text := string(data)
	name, desc := parseSkillMetadata(text)
	if name == "" {
		name = filepath.Base(filepath.Dir(resolved))
	}
	logical, err := skillLogicalPath(realDir, resolved)
	if err != nil {
		return SkillReadResult{}, fmt.Errorf("skill path denied: %w", err)
	}
	if offset < 0 {
		offset = 0
	}
	if maxChars <= 0 {
		maxChars = defaultSkillReadMax
	}
	if maxChars > maxSkillReadMax {
		maxChars = maxSkillReadMax
	}
	runes := []rune(text)
	if offset > len(runes) {
		offset = len(runes)
	}
	end := offset + maxChars
	if end > len(runes) {
		end = len(runes)
	}
	res := SkillReadResult{
		Name:        name,
		Description: truncateRunes(desc, 300),
		Path:        logical,
		Content:     string(runes[offset:end]),
		Offset:      offset,
		TotalChars:  len(runes),
		Truncated:   end < len(runes),
	}
	if res.Truncated {
		res.NextOffset = end
	}
	return res, nil
}

// FormatSkillRead renders a readable, engine-safe (under 6000 chars) chunk.
func FormatSkillRead(res SkillReadResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "skill: %s\npath: %s\n", res.Name, res.Path)
	if res.Description != "" {
		fmt.Fprintf(&sb, "description: %s\n", res.Description)
	}
	fmt.Fprintf(&sb, "chars: %d-%d of %d", res.Offset, res.Offset+len([]rune(res.Content)), res.TotalChars)
	if res.NextOffset > 0 {
		fmt.Fprintf(&sb, " (next_offset=%d)", res.NextOffset)
	}
	sb.WriteString("\n---\n")
	sb.WriteString(res.Content)
	return sb.String()
}

func skillLogicalPath(dir, path string) (string, error) {
	rel, err := filepath.Rel(dir, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes skills directory")
	}
	return filepath.ToSlash(filepath.Join("skills", rel)), nil
}

func readSkillHead(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func extractSkillDesc(md string) string {
	if _, desc := parseSkillMetadata(md); desc != "" {
		return desc
	}
	return "Local guidance skill."
}

// parseSkillMetadata reads YAML frontmatter name/description fields, including
// quoted values and folded/literal block scalars (e.g. description: >).
func parseSkillMetadata(md string) (name, desc string) {
	fm, ok := splitFrontmatter(md)
	if !ok {
		return "", ""
	}
	lines := strings.Split(fm, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			continue
		}
		key, val, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key != "name" && key != "description" {
			continue
		}
		valTrim := strings.TrimSpace(val)
		var text string
		switch valTrim {
		case ">", ">-", ">+", "|", "|-", "|+":
			var block []string
			for i+1 < len(lines) {
				next := lines[i+1]
				if next == "" {
					block = append(block, "")
					i++
					continue
				}
				if next[0] != ' ' && next[0] != '\t' {
					break
				}
				block = append(block, strings.TrimSpace(next))
				i++
			}
			if strings.HasPrefix(valTrim, "|") {
				text = strings.TrimSpace(strings.Join(block, "\n"))
			} else {
				text = strings.Join(block, " ")
			}
		default:
			text = unquoteYAML(valTrim)
		}
		text = strings.TrimSpace(text)
		if key == "name" {
			name = text
		} else {
			desc = collapseWhitespace(text)
		}
	}
	return name, desc
}

func splitFrontmatter(md string) (string, bool) {
	md = strings.TrimPrefix(md, "\ufeff")
	md = strings.ReplaceAll(md, "\r\n", "\n")
	if !strings.HasPrefix(md, "---\n") {
		return "", false
	}
	rest := md[4:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return "", false
	}
	return rest[:end], true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return s
	}
	if s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return s[1 : len(s)-1]
	}
	if s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	if limit <= 1 {
		return string(r[:limit])
	}
	return string(r[:limit-1]) + "…"
}
