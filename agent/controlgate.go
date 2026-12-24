package agent

import (
	"context"
	"os"
	"strings"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/intercept"
)

// Control gate setting keys (persisted operator overrides). Environment
// variables ARES_GATE_MODE / ARES_GATE_RULES provide startup defaults.
const (
	SettingGateMode  = "gate.mode"
	SettingGateRules = "gate.rules"
)

// ControlGateConfig loads the effective approval/control-gate configuration.
// Persisted settings override environment variables. Invalid configuration is
// returned as an error so callers can fail closed.
func ControlGateConfig(ctx context.Context, store db.Store) (intercept.ControlGateConfig, error) {
	mode := os.Getenv("ARES_GATE_MODE")
	rules := os.Getenv("ARES_GATE_RULES")
	if store != nil {
		if settings, err := store.ListSettings(ctx); err == nil {
			if v, ok := settings[SettingGateMode]; ok && strings.TrimSpace(v) != "" {
				mode = v
			}
			if v, ok := settings[SettingGateRules]; ok {
				rules = v
			}
		}
	}
	return intercept.ParseGateConfig(mode, rules)
}

// gateInvocation derives the canonical command text and argv used for control
// gate rule matching. Only shell-capable, scanner, deferred-security and
// approval/scope-gated tools are evaluated.
func gateInvocation(toolName string, str func(string) string, argList func(string) []string) (string, []string, bool) {
	switch toolName {
	case "shell":
		cmd := str("command")
		if cmd == "" {
			cmd = str("cmd")
		}
		return cmd, nil, true
	case "python":
		code := str("code")
		argv := []string{"python3", "-c", code}
		return strings.Join(argv, " "), argv, true
	case "git":
		argv := append([]string{"git", str("subcommand")}, argList("args")...)
		return strings.Join(argv, " "), argv, true
	case "exploit_poc":
		return str("command"), nil, true
	case "ghidra":
		argv := []string{"analyzeHeadless", "/tmp/ghidra-project", "ares", "-import", str("path")}
		argv = append(argv, argList("args")...)
		return strings.Join(argv, " "), argv, true
	case "browser":
		target := str("url")
		if target == "" {
			target = str("target")
		}
		argv := []string{"playwright", "screenshot", target}
		return strings.Join(argv, " "), argv, true
	case "web_search":
		return "web_search " + str("query"), []string{"web_search", str("query")}, true
	case "web_fetch":
		return "web_fetch " + str("url"), []string{"web_fetch", str("url")}, true
	}
	if bin := securityTools[toolName]; bin != "" {
		target := str("target")
		if target == "" {
			target = str("url")
		}
		if target == "" {
			target = str("host")
		}
		argv := []string{bin}
		argv = append(argv, argList("args")...)
		argv = append(argv, strings.Fields(str("flags"))...)
		if target != "" {
			argv = append(argv, target)
		}
		argv = compactArgv(argv)
		return strings.Join(argv, " "), argv, true
	}
	return "", nil, false
}
