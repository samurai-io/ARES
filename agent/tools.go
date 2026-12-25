package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/egress"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/mcphttp"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/sandbox"
)

// ToolExecContext carries the governance context for one tool invocation.
type ToolExecContext struct {
	TaskID        string
	IntentID      string
	AgentID       string
	Actor         string
	WorkspaceRoot string
	Policy        sandbox.Policy
	Runner        *sandbox.Runner
	Governor      *egress.Governor
	MCPClient     *mcphttp.Client
	Store         db.Store
}

var securityTools = map[string]string{
	"nmap": "nmap", "nuclei": "nuclei", "httpx": "httpx", "subfinder": "subfinder",
	"katana": "katana", "ffuf": "ffuf", "sqlmap": "sqlmap", "dalfox": "dalfox",
}

var shellCategory = map[string]bool{"shell": true, "python": true, "git": true, "ghidra": true, "browser": true, "exploit_poc": true}

var exploitForbiddenPatterns = []string{
	"rm -rf", "mkfs", "dd if=", ":(){", "shutdown", "reboot", "poweroff", "halt",
	"useradd", "usermod", "crontab", "authorized_keys", "systemctl enable",
	"nc -e", "ncat -e", "bash -i", "sh -i", "/dev/tcp/", "base64 -d | sh", "base64 -d|sh",
	"| sh", "| bash", "|sh", "|bash", "--os-shell", "--os-pwn", "--os-cmd",
	"--file-write", "--file-dest", "--file-read", "--dump-all", "--dump",
	"--sql-shell", "--sql-query", "--sql-file", "--passwords", "--privileges", "--eval",
	"drop table", "truncate table", "delete from", "history -c", "iptables -f",
	"chmod 777 /", "chown -r", "ransom", "mimikatz", "secretsdump", "psexec",
	"evil-winrm", "proxychains", "socat", "chisel", "ngrok", "sshpass",
	"> /etc/", ">> /etc/", "> /root/", ">> /root/", ".ssh/",
}

var exploitSQLWriteRe = regexp.MustCompile(`(?i)\b(update\s+[\w.\"]+\s+set|insert\s+into|alter\s+table)\b`)

// exploitPayloadViolation rejects destructive, persistence, lateral-movement,
// DoS, bulk-exfiltration and data-mutating exploitation payloads. Bounded
// proof-of-concept checks (for example sqlmap --batch --level=1 --risk=1,
// dalfox, nuclei templates or minimal HTTP probes) remain permitted.
func exploitPayloadViolation(command string) error {
	lower := strings.ToLower(command)
	for _, pat := range exploitForbiddenPatterns {
		if strings.Contains(lower, pat) {
			return fmt.Errorf("%w: forbidden exploitation payload pattern %q", intercept.ErrCommandDenied, pat)
		}
	}
	if exploitSQLWriteRe.MatchString(command) {
		return fmt.Errorf("%w: data-mutating SQL payloads are forbidden in exploitation proof", intercept.ErrCommandDenied)
	}
	return nil
}

// exploitationGuardedWorkflow reports whether the workflow preset requires
// explicit operator authorization, so all shell-capable actions in the task
// receive the same destructive/persistence payload guardrails as exploit_poc.
func exploitationGuardedWorkflow(id string) bool {
	preset, ok := FindWorkflowPreset(id)
	return ok && preset.RequiresApproval
}

func ExecuteTool(ctx context.Context, ec ToolExecContext, name string, args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	start := time.Now()
	toolRec, err := ec.Store.GetTool(ctx, name)
	if err != nil || !toolRec.Enabled {
		err = fmt.Errorf("tool %q is unknown or disabled", name)
		recordAudit(ctx, ec, name, "", "", "", "denied", err, start)
		return "", err
	}
	toolName := toolRec.Name

	// Tool-level agent binding (operator controls).
	if len(toolRec.AllowedAgents) > 0 && ec.AgentID != "" {
		ok := false
		for _, a := range toolRec.AllowedAgents {
			if a == ec.AgentID || a == "*" {
				ok = true
				break
			}
		}
		if !ok {
			err = fmt.Errorf("tool %q is not bound to agent %q", toolName, ec.AgentID)
			recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
			return "", err
		}
	}
	// Task-level tool policy (workflow presets cap the tools a task may use).
	taskWorkflow := ""
	taskBeginner := BeginnerModeEnabled(ctx, ec.Store)
	if ec.TaskID != "" {
		if taskRec, terr := ec.Store.GetTask(ctx, ec.TaskID); terr == nil {
			taskWorkflow = taskRec.Workflow
			if taskRec.BeginnerMode {
				taskBeginner = true
			}
			if len(taskRec.ToolPolicy) > 0 && !containsStr(taskRec.ToolPolicy, toolName) {
				err = fmt.Errorf("tool %q is not permitted by task %q tool policy", toolName, ec.TaskID)
				recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
				return "", err
			}
		}
	}
	// Beginner Mode hard enforcement (cannot be bypassed by prompts or tool_unlock).
	if taskBeginner {
		var argTokens []string
		for _, k := range []string{"subcommand", "flags", "args", "command", "cmd", "url", "target"} {
			rawArg, ok := args[k]
			if !ok {
				continue
			}
			switch x := rawArg.(type) {
			case []any:
				for _, p := range x {
					argTokens = append(argTokens, strings.Fields(fmt.Sprint(p))...)
				}
			case []string:
				for _, p := range x {
					argTokens = append(argTokens, strings.Fields(p)...)
				}
			default:
				argTokens = append(argTokens, strings.Fields(fmt.Sprint(rawArg))...)
			}
		}
		if berr := CheckBeginnerTool(toolName, "", argTokens); berr != nil {
			err = fmt.Errorf("%w: %v", intercept.ErrCommandDenied, berr)
			recordAudit(ctx, ec, toolName, "", strings.Join(argTokens, " "), "", "denied", err, start)
			return "", err
		}
	}
	// Agent-level tool visibility + toggles.
	agentRec, aerr := ec.Store.GetAgent(ctx, ec.AgentID)
	if aerr == nil {
		if !agentToolVisible(agentRec, toolName) && toolName != "tool_search" && toolName != "tool_unlock" {
			err = fmt.Errorf("tool %q is not visible to agent %q", toolName, ec.AgentID)
			recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
			return "", err
		}
		if shellCategory[toolName] && !agentRec.ShellEnabled {
			err = fmt.Errorf("shell access is disabled for agent %q", ec.AgentID)
			recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
			return "", err
		}
		if (toolName == "web_search" || toolName == "web_fetch") && !agentRec.WebSearchEnabled {
			err = fmt.Errorf("web search is disabled for agent %q", ec.AgentID)
			recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
			return "", err
		}
	}
	// Deferred tools must be unlocked for this agent/task.
	if toolRec.Deferred && toolName != "tool_unlock" {
		unlocks, _ := ec.Store.ListUnlockedTools(ctx, ec.AgentID, ec.TaskID)
		unlocked := false
		for _, u := range unlocks {
			if u.ToolName == toolName {
				unlocked = true
				break
			}
		}
		if !unlocked {
			err = fmt.Errorf("tool %q is deferred; call tool_unlock first", toolName)
			recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
			return "", err
		}
	}
	for k, v := range toolRec.Defaults {
		if _, exists := args[k]; !exists {
			args[k] = v
		}
	}
	str := func(k string) string {
		if v, ok := args[k]; ok {
			switch x := v.(type) {
			case string:
				return x
			case []any:
				parts := make([]string, 0, len(x))
				for _, p := range x {
					parts = append(parts, fmt.Sprint(p))
				}
				return strings.Join(parts, " ")
			default:
				return fmt.Sprint(v)
			}
		}
		return ""
	}
	argList := func(k string) []string {
		v, ok := args[k]
		if !ok {
			return nil
		}
		switch x := v.(type) {
		case []any:
			out := make([]string, 0, len(x))
			for _, p := range x {
				out = append(out, fmt.Sprint(p))
			}
			return out
		case []string:
			return append([]string(nil), x...)
		case string:
			return strings.Fields(x)
		default:
			return strings.Fields(fmt.Sprint(v))
		}
	}

	// Approval/control gate: hard-denied commands and operator deny rules are
	// enforced before any pending approval, even in auto_approve mode. Rules
	// can allow, deny, or require approval for shell-capable/scanner tools;
	// auto_approve only satisfies approval requirements and never overrides
	// deny rules or hard-denied destructive patterns.
	baseRequiresApproval := (ec.Policy.RequireShellApproval && shellCategory[toolName]) || toolRec.ApprovalRequired
	gateCommand, gateArgv, gateApplicable := gateInvocation(toolName, str, argList)
	if gateApplicable {
		gateCfg, gerr := ControlGateConfig(ctx, ec.Store)
		if gerr != nil {
			err = fmt.Errorf("%w: invalid control gate configuration: %v", intercept.ErrCommandDenied, gerr)
			recordAudit(ctx, ec, toolName, "", gateCommand, "", "denied", err, start)
			return "", err
		}
		decision, derr := intercept.ResolveApproval(gateCfg, gateCommand, gateArgv, baseRequiresApproval)
		if derr != nil {
			err = fmt.Errorf("%w: control gate evaluation failed: %v", intercept.ErrCommandDenied, derr)
			recordAudit(ctx, ec, toolName, "", gateCommand, "", "denied", err, start)
			return "", err
		}
		if decision.Denied || decision.Action == intercept.ControlDeny {
			err = fmt.Errorf("%w: %s", intercept.ErrCommandDenied, decision.Description)
			recordAudit(ctx, ec, toolName, "", gateCommand, "", "denied", err, start)
			return "", err
		}
		if decision.NeedsHuman {
			payload := str("command")
			if toolName == "exploit_poc" {
				payload = fmt.Sprintf("target=%s | test_bounds=%s | command=%s", str("target"), str("test_bounds"), str("command"))
			}
			if payload == "" {
				if b, merr := json.Marshal(args); merr == nil {
					payload = toolName + " " + string(b)
				} else {
					payload = strings.Join(append([]string{toolName}, argList("args")...), " ")
				}
			}
			approved := false
			pendingID := ""
			if all, lerr := ec.Store.ListApprovals(ctx); lerr == nil {
				for _, ap := range all {
					if ap.TaskID != ec.TaskID || ap.AgentID != ec.AgentID || ap.Action != toolName || ap.Payload != payload {
						continue
					}
					if ap.Status == "approved" {
						approved = true
						break
					}
					if ap.Status == "pending" && pendingID == "" {
						pendingID = ap.ID
					}
				}
			}
			if !approved {
				if pendingID == "" {
					reason := "shell-capable tool invocation requires operator approval"
					if decision.Description != "" {
						reason = "control gate approval required: " + decision.Description
					}
					approval, aerr := ec.Store.CreateApproval(ctx, db.Approval{
						TaskID: ec.TaskID, AgentID: ec.AgentID, Action: toolName,
						Payload: payload, Reason: reason,
						Status: "pending",
					})
					if aerr != nil {
						recordAudit(ctx, ec, toolName, "", payload, "", "error", aerr, start)
						return "", aerr
					}
					pendingID = approval.ID
				}
				err = fmt.Errorf("%w: approval %s pending for %s", intercept.ErrApprovalNeeded, pendingID, toolName)
				recordAudit(ctx, ec, toolName, "", payload, "", "pending_approval", err, start)
				return "", err
			}
		}
	}

	// Scope gate: global allow/block rules plus task scope.
	rules, err := ec.Store.ListTargetRules(ctx)
	if err != nil {
		recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
		return "", err
	}
	gate := intercept.NewTargetGate(rules, false)
	var scope []string
	if ec.TaskID != "" {
		t, terr := ec.Store.GetTask(ctx, ec.TaskID)
		if terr != nil {
			err := fmt.Errorf("task scope lookup failed: %w", terr)
			recordAudit(ctx, ec, toolName, "", "", "", "denied", err, start)
			return "", err
		}
		scope = t.Scope
	}
	// Fail closed: a task without an explicit scope (and no global allow
	// rules) may only use non-targeting actions.
	if len(scope) == 0 && !gate.HasAllowRules() {
		gate = intercept.NewTargetGate(rules, true)
	}
	cmdGate := intercept.NewCommandGate()

	var raw string
	var targetDesc, commandDesc string
	switch {
	case toolName == "tool_search":
		tools, err := ec.Store.ListTools(ctx)
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		q := strings.ToLower(str("query"))
		out := make([]map[string]any, 0)
		for _, tl := range tools {
			if !tl.Enabled {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(tl.Name+" "+tl.Description), q) {
				continue
			}
			out = append(out, map[string]any{"name": tl.Name, "description": tl.Description, "category": tl.Category, "deferred": tl.Deferred, "requires_scope": tl.RequiresScope})
		}
		b, _ := json.Marshal(out)
		raw = string(b)
		commandDesc = "tool_search " + str("query")

	case toolName == "tool_unlock":
		if taskBeginner {
			err := fmt.Errorf("%w: unlocking deferred tools is disabled in Beginner Mode", ErrBeginnerModeBlocked)
			recordAudit(ctx, ec, toolName, str("tool"), "", "", "denied", err, start)
			return "", err
		}
		want := str("tool")
		tl, err := ec.Store.GetTool(ctx, want)
		if err != nil {
			recordAudit(ctx, ec, toolName, want, "", "", "error", err, start)
			return "", err
		}
		if err := ec.Store.UnlockTool(ctx, db.ToolUnlock{AgentID: ec.AgentID, ToolName: tl.Name, TaskID: ec.TaskID}); err != nil {
			recordAudit(ctx, ec, toolName, want, "", "", "error", err, start)
			return "", err
		}
		raw = fmt.Sprintf("tool %q unlocked for agent %q in task %q", tl.Name, ec.AgentID, ec.TaskID)
		targetDesc = want
		commandDesc = "tool_unlock " + want

	case toolName == "asset_lookup":
		assets, err := ec.Store.ListAssets(ctx, str("query"))
		if err != nil {
			recordAudit(ctx, ec, toolName, str("query"), "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(assets)
		raw = string(b)
	case toolName == "asset_upsert":
		a, err := ec.Store.UpsertAsset(ctx, db.Asset{Kind: defaultStr(str("kind"), "service"), Value: str("value"), Owner: defaultStr(str("owner"), ec.AgentID), Labels: argList("labels")})
		if err != nil {
			recordAudit(ctx, ec, toolName, str("value"), "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(a)
		raw = string(b)
		targetDesc = a.Value
	case toolName == "graph_query":
		if ec.TaskID == "" {
			err := errors.New("task_id required for graph_query")
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		g, err := ec.Store.GetExplorationGraph(ctx, ec.TaskID)
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(g)
		raw = string(b)
	case toolName == "fact_record":
		f, err := ec.Store.AddFact(ctx, db.Fact{TaskID: ec.TaskID, GoalID: str("goal_id"), IntentID: ec.IntentID, Statement: str("statement"), Source: defaultStr(str("source"), ec.AgentID), Confidence: 0.75})
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(f)
		raw = string(b)
	case toolName == "finding_propose":
		candidate := report.Finding{
			TaskID: ec.TaskID, Title: str("title"), Severity: defaultStr(str("severity"), "info"), Status: "candidate",
			TestedRoute: str("tested_route"), Preconditions: str("preconditions"), Outcome: str("outcome"),
			MeasuredImpact: str("measured_impact"), Counterevidence: str("counterevidence"),
			ConfidenceRationale: str("confidence_rationale"), TestBounds: str("test_bounds"),
			ProofBasis: str("proof_basis"), Remediation: str("remediation"),
			EvidenceIDs: argList("evidence_ids"), TrafficIDs: argList("traffic_ids"), AssetIDs: argList("asset_ids"),
		}
		if verr := validateFindingCandidate(ctx, ec, candidate); verr != nil {
			recordAudit(ctx, ec, toolName, str("title"), "", "", "denied", verr, start)
			return "", verr
		}
		f, err := ec.Store.CreateFinding(ctx, candidate)
		if err != nil {
			recordAudit(ctx, ec, toolName, str("title"), "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(f)
		raw = string(b)
		targetDesc = str("tested_route")
	case toolName == "evidence_attach":
		ev, err := ec.Store.AddEvidence(ctx, db.Evidence{TaskID: ec.TaskID, Title: defaultStr(str("title"), "Evidence artifact"), Kind: defaultStr(str("kind"), "document"), Content: str("content"), Source: ec.AgentID})
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(ev)
		raw = string(b)
	case toolName == "traffic_lookup":
		list, err := ec.Store.ListTraffic(ctx, ec.TaskID)
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(list)
		raw = string(b)
	case toolName == "trace_search":
		events, err := ec.Store.ListActivity(ctx, str("task_id"), 50)
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		q := strings.ToLower(str("query"))
		var filtered []db.ActivityEvent
		for _, e := range events {
			if q == "" || strings.Contains(strings.ToLower(e.Message), q) {
				filtered = append(filtered, e)
			}
		}
		b, _ := json.Marshal(filtered)
		raw = string(b)
	case toolName == "workspace_read":
		text, err := sandbox.ReadWorkspaceFile(ec.WorkspaceRoot, str("path"))
		if err != nil {
			recordAudit(ctx, ec, toolName, str("path"), "", "", "denied", err, start)
			return "", err
		}
		raw = text
		targetDesc = str("path")
	case toolName == "cross_task_list":
		tasks, err := ec.Store.ListTasks(ctx)
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		b, _ := json.Marshal(tasks)
		raw = string(b)
	case toolName == "skill_search":
		if path := strings.TrimSpace(str("path")); path != "" {
			offset, _ := strconv.Atoi(strings.TrimSpace(str("offset")))
			maxChars, _ := strconv.Atoi(strings.TrimSpace(str("max_chars")))
			res, err := ReadSkill(ec.WorkspaceRoot, path, offset, maxChars)
			if err != nil {
				status := "error"
				if strings.Contains(err.Error(), "denied") {
					status = "denied"
				}
				recordAudit(ctx, ec, toolName, path, "read skill", "", status, err, start)
				return "", err
			}
			raw = FormatSkillRead(res)
			targetDesc = res.Path
			commandDesc = fmt.Sprintf("read skill offset=%d max_chars=%d", res.Offset, maxChars)
			_ = ec.Store.AddSkillUsage(ctx, db.SkillUsage{SkillName: res.Name, AgentID: ec.AgentID, TaskID: ec.TaskID, Outcome: "read"})
			break
		}
		q := strings.ToLower(str("query"))
		limit, _ := strconv.Atoi(strings.TrimSpace(str("limit")))
		matches := SearchSkills(ec.WorkspaceRoot, q, limit)
		if matches == nil {
			matches = []SkillSearchMatch{}
		}
		for _, m := range matches {
			_ = ec.Store.AddSkillUsage(ctx, db.SkillUsage{SkillName: m.Name, AgentID: ec.AgentID, TaskID: ec.TaskID, Outcome: "searched"})
		}
		b, _ := json.Marshal(matches)
		raw = string(b)
		targetDesc = q
		commandDesc = "skill_search query"
	case toolName == "mcp_invoke":
		if ec.MCPClient == nil {
			err := errors.New("MCP client unavailable")
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		servers, err := ec.Store.ListMCPServers(ctx)
		if err != nil {
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		srvName := str("server")
		var target *mcphttp.ServerConfig
		for i := range servers {
			if servers[i].Name == srvName || servers[i].ID == srvName {
				target = &servers[i]
				break
			}
		}
		if target == nil {
			err := fmt.Errorf("MCP server %q not found", srvName)
			recordAudit(ctx, ec, toolName, srvName, "", "", "denied", err, start)
			return "", err
		}
		if aerr == nil {
			ok := false
			for _, m := range agentRec.AllowedMCP {
				if m == "*" || m == target.Name || m == target.ID {
					ok = true
					break
				}
			}
			if !ok {
				err := fmt.Errorf("MCP server %q is not visible to agent %q", target.Name, ec.AgentID)
				recordAudit(ctx, ec, toolName, target.Name, "", "", "denied", err, start)
				return "", err
			}
		}
		toolArgs, _ := args["arguments"].(map[string]any)
		res, err := ec.MCPClient.CallTool(ctx, *target, str("tool"), toolArgs)
		if err != nil {
			recordAudit(ctx, ec, toolName, target.Name, str("tool"), "", "error", err, start)
			return "", err
		}
		raw = res
		targetDesc = target.Name
		commandDesc = "mcp " + target.Name + ":" + str("tool")

	case toolName == "shell":
		command := str("command")
		if command == "" {
			command = str("cmd")
		}
		if exploitationGuardedWorkflow(taskWorkflow) {
			if verr := exploitPayloadViolation(command); verr != nil {
				recordAudit(ctx, ec, toolName, "", command, "", "denied", verr, start)
				return "", verr
			}
		}
		inspection, err := cmdGate.CheckCommand(command, gate, scope, false)
		targetDesc, commandDesc = strings.Join(inspection.Targets, ","), command
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "denied", err, start)
			return "", err
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Shell: command, Dir: str("dir"), Env: envMap(args["env"])})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		raw = formatExec(res)

	case toolName == "git":
		sub := strings.ToLower(str("subcommand"))
		allowedGit := map[string]bool{"status": true, "log": true, "diff": true, "show": true, "branch": true, "remote": true, "rev-parse": true, "ls-files": true, "grep": true, "describe": true, "tag": true, "blame": true, "config": true}
		if !allowedGit[sub] {
			err := fmt.Errorf("%w: git subcommand %q is not permitted", intercept.ErrCommandDenied, sub)
			recordAudit(ctx, ec, toolName, "", "git "+sub, "", "denied", err, start)
			return "", err
		}
		argv := append([]string{"git", sub}, argList("args")...)
		joined := strings.Join(argv, " ")
		_, err := cmdGate.CheckCommand(joined, gate, scope, false)
		targetDesc, commandDesc = strings.Join(intercept.ExtractTargets(joined), ","), joined
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "denied", err, start)
			return "", err
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Argv: argv, Dir: str("dir")})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		raw = formatExec(res)

	case toolName == "python":
		code := str("code")
		if code == "" {
			err := fmt.Errorf("%w: python code is required", intercept.ErrCommandDenied)
			recordAudit(ctx, ec, toolName, "", "python3 -c <empty>", "", "denied", err, start)
			return "", err
		}
		if strings.Contains(strings.ToLower(code), "rm -rf") {
			err := fmt.Errorf("%w: prohibited python payload", intercept.ErrCommandDenied)
			recordAudit(ctx, ec, toolName, "", "python3 -c", "", "denied", err, start)
			return "", err
		}
		if exploitationGuardedWorkflow(taskWorkflow) {
			if verr := exploitPayloadViolation(code); verr != nil {
				recordAudit(ctx, ec, toolName, "", "python3 -c", "", "denied", verr, start)
				return "", verr
			}
		}
		_, err := cmdGate.CheckCommand(code, gate, scope, false)
		targetDesc, commandDesc = strings.Join(intercept.ExtractTargets(code), ","), "python3 -c <code>"
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "denied", err, start)
			return "", err
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Argv: []string{"python3", "-c", code}, Dir: str("dir")})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		raw = formatExec(res)

	case toolName == "exploit_poc":
		command := strings.TrimSpace(str("command"))
		target := strings.TrimSpace(str("target"))
		bounds := strings.TrimSpace(str("test_bounds"))
		if command == "" || target == "" {
			err := fmt.Errorf("%w: exploit_poc requires command and target", intercept.ErrCommandDenied)
			recordAudit(ctx, ec, toolName, target, command, "", "denied", err, start)
			return "", err
		}
		if err := exploitPayloadViolation(command); err != nil {
			recordAudit(ctx, ec, toolName, target, command, "", "denied", err, start)
			return "", err
		}
		targetDesc, commandDesc = target, command
		if _, err := cmdGate.CheckCommand(command, gate, scope, false); err != nil {
			recordAudit(ctx, ec, toolName, target, command, "", "denied", err, start)
			return "", err
		}
		if err := gate.Check(target, scope); err != nil {
			recordAudit(ctx, ec, toolName, target, command, "", "denied", err, start)
			return "", err
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Shell: command, Dir: str("dir")})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		out := formatExec(res)
		ev, evErr := ec.Store.AddEvidence(ctx, db.Evidence{
			TaskID: ec.TaskID, Title: "Exploit PoC: " + target, Kind: "exploit_poc",
			Content: sandbox.FrameUntrusted("exploit_poc", fmt.Sprintf("target=%s\ntest_bounds=%s\ncommand=%s\n\n%s", target, bounds, command, out)),
			Source:  ec.AgentID,
		})
		if evErr != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", evErr, start)
			return "", fmt.Errorf("exploit_poc evidence capture failed: %w", evErr)
		}
		raw = out + "\nevidence_id: " + ev.ID + "\ntarget: " + target + "\ntest_bounds: " + bounds

	case securityTools[toolName] != "":
		bin := securityTools[toolName]
		target := str("target")
		if target == "" {
			target = str("url")
		}
		if target == "" {
			target = str("host")
		}
		var argv []string
		argv = append(argv, bin)
		argv = append(argv, argList("args")...)
		if toolName == "nmap" || toolName == "subfinder" || toolName == "httpx" {
			argv = append(argv, strings.Fields(str("flags"))...)
			argv = append(argv, target)
		} else {
			argv = append(argv, strings.Fields(str("flags"))...)
			argv = append(argv, target)
		}
		argv = compactArgv(argv)
		commandDesc = strings.Join(argv, " ")
		if exploitationGuardedWorkflow(taskWorkflow) {
			if verr := exploitPayloadViolation(commandDesc); verr != nil {
				recordAudit(ctx, ec, toolName, target, commandDesc, "", "denied", verr, start)
				return "", verr
			}
		}
		targets, err := cmdGate.CheckArgv(toolName, argv, gate, scope, true)
		if err != nil && len(targets) == 0 {
			// If target wasn't extracted (e.g. domain in URL was), evaluate explicit target.
			extracted := append([]string{}, targets...)
			if target != "" {
				extracted = append(extracted, target)
			}
			if terr := gate.CheckMany(extracted, scope, true); terr != nil {
				recordAudit(ctx, ec, toolName, target, commandDesc, "", "denied", terr, start)
				return "", terr
			}
		} else if err != nil {
			recordAudit(ctx, ec, toolName, target, commandDesc, "", "denied", err, start)
			return "", err
		}
		targetDesc = strings.Join(targets, ",")
		if targetDesc == "" {
			targetDesc = target
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Argv: argv, Dir: str("dir")})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		raw = formatExec(res)

	case toolName == "ghidra":
		artifact := str("path")
		clean := filepath.Clean(strings.TrimPrefix(artifact, "/"))
		if artifact == "" || strings.HasPrefix(clean, "..") || filepath.IsAbs(artifact) {
			err := fmt.Errorf("%w: valid workspace artifact path is required", sandbox.ErrPathDenied)
			recordAudit(ctx, ec, toolName, artifact, "", "", "denied", err, start)
			return "", err
		}
		argv := []string{"analyzeHeadless", "/tmp/ghidra-project", "ares", "-import", filepath.ToSlash(filepath.Join("/workspace", clean))}
		argv = append(argv, argList("args")...)
		commandDesc = strings.Join(argv, " ")
		targetDesc = artifact
		if _, err := cmdGate.CheckArgv(toolName, argv, gate, scope, false); err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "denied", err, start)
			return "", err
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Argv: argv})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		raw = formatExec(res)

	case toolName == "browser":
		target := str("url")
		if target == "" {
			target = str("target")
		}
		action := defaultStr(str("action"), "title")
		outPath := defaultStr(str("output"), "artifacts/browser-"+fmt.Sprint(time.Now().Unix())+".png")
		cleanOut := filepath.Clean(strings.TrimPrefix(outPath, "/"))
		if strings.HasPrefix(cleanOut, "..") || filepath.IsAbs(outPath) {
			err := fmt.Errorf("%w: invalid browser output path", sandbox.ErrPathDenied)
			recordAudit(ctx, ec, toolName, target, "", "", "denied", err, start)
			return "", err
		}
		argv := []string{"npx", "--yes", "playwright", "screenshot", "--wait-for-timeout", "1500", target, filepath.ToSlash(filepath.Join("/workspace", cleanOut))}
		commandDesc = fmt.Sprintf("playwright %s %s", action, target)
		targetDesc = target
		if err := gate.Check(target, scope); err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "denied", err, start)
			return "", err
		}
		if _, err := cmdGate.CheckArgv(toolName, argv, gate, scope, true); err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "denied", err, start)
			return "", err
		}
		res, err := ec.runCommand(ctx, sandbox.ExecRequest{TaskID: ec.TaskID, IntentID: ec.IntentID, AgentID: ec.AgentID, Tool: toolName, Argv: argv})
		if err != nil {
			recordAudit(ctx, ec, toolName, targetDesc, commandDesc, "", "error", err, start)
			return "", err
		}
		raw = formatExec(res) + "\nscreenshot workspace path: " + cleanOut

	case toolName == "web_search":
		q := strings.TrimSpace(str("query"))
		if q == "" {
			err := errors.New("query is required")
			recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
			return "", err
		}
		gov := ec.Governor
		if gov == nil {
			gov = egress.NewGovernor(egress.Config{})
		}
		out, provider, serr := performWebSearch(ctx, gov, q)
		if serr != nil {
			status := "error"
			if strings.Contains(serr.Error(), "blocked") || strings.Contains(serr.Error(), "denied") || strings.Contains(serr.Error(), "only http") {
				status = "denied"
			}
			recordAudit(ctx, ec, toolName, q, "", "", status, serr, start)
			return "", serr
		}
		raw = fmt.Sprintf("provider=%s\n%s", provider, out)
		targetDesc = q
		commandDesc = "web_search[" + provider + "] " + q

	case toolName == "web_fetch":
		rawURL := str("url")
		gov := ec.Governor
		if gov == nil {
			gov = egress.NewGovernor(egress.Config{})
		}
		if _, err := gov.ValidateURL(ctx, rawURL, false); err != nil {
			recordAudit(ctx, ec, toolName, rawURL, "", "", "denied", err, start)
			return "", err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		req.Header.Set("User-Agent", "ARES-X/1.0")
		resp, err := gov.NewClient(false).Do(req)
		if err != nil {
			recordAudit(ctx, ec, toolName, rawURL, "", "", "error", err, start)
			return "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		raw = string(body)
		targetDesc = rawURL
		commandDesc = "web_fetch " + rawURL

	default:
		err := fmt.Errorf("tool %q has no runtime handler", toolName)
		recordAudit(ctx, ec, toolName, "", "", "", "error", err, start)
		return "", err
	}

	_ = ec.Store.IncrementToolUsage(ctx, toolRec.ID)
	recordAudit(ctx, ec, toolName, targetDesc, commandDesc, truncateStr(raw, 4000), "ok", nil, start)
	return ec.Policy.Frame("tool:"+toolName, raw), nil
}

func validateFindingCandidate(ctx context.Context, ec ToolExecContext, f report.Finding) error {
	if strings.TrimSpace(f.Title) == "" {
		return errors.New("finding_propose requires title")
	}
	required := map[string]string{
		"tested_route": f.TestedRoute, "preconditions": f.Preconditions, "outcome": f.Outcome,
		"measured_impact": f.MeasuredImpact, "counterevidence": f.Counterevidence,
		"confidence_rationale": f.ConfidenceRationale, "test_bounds": f.TestBounds,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("finding_propose requires non-empty %s", name)
		}
	}
	if len(f.EvidenceIDs) == 0 && len(f.TrafficIDs) == 0 {
		return errors.New("finding_propose requires at least one evidence_id or traffic_id")
	}
	if len(f.EvidenceIDs) > 0 {
		list, err := ec.Store.ListEvidence(ctx, ec.TaskID)
		if err != nil {
			return err
		}
		known := map[string]bool{}
		for _, ev := range list {
			known[ev.ID] = true
		}
		for _, id := range f.EvidenceIDs {
			if !known[id] {
				return fmt.Errorf("evidence_id %q not found for task", id)
			}
		}
	}
	if len(f.TrafficIDs) > 0 {
		list, err := ec.Store.ListTraffic(ctx, ec.TaskID)
		if err != nil {
			return err
		}
		known := map[string]bool{}
		for _, tr := range list {
			known[tr.ID] = true
		}
		for _, id := range f.TrafficIDs {
			if !known[id] {
				return fmt.Errorf("traffic_id %q not found for task", id)
			}
		}
	}
	return nil
}

func (ec ToolExecContext) runCommand(ctx context.Context, req sandbox.ExecRequest) (sandbox.ExecResult, error) {
	if ec.Runner == nil {
		return sandbox.ExecResult{}, errors.New("sandbox runner unavailable")
	}
	return ec.Runner.Exec(ctx, req)
}

func agentToolVisible(a db.AgentRecord, tool string) bool {
	if len(a.AllowedTools) == 0 {
		return false
	}
	for _, t := range a.AllowedTools {
		if t == "*" || t == tool {
			return true
		}
	}
	return false
}

func recordAudit(ctx context.Context, ec ToolExecContext, tool, target, command, result, status string, err error, start time.Time) {
	if ec.Store == nil {
		return
	}
	actor := ec.Actor
	if actor == "" {
		actor = ec.AgentID
	}
	if actor == "" {
		actor = "system"
	}
	msg := ""
	if err != nil {
		msg = truncateStr(err.Error(), 600)
	}
	_, _ = ec.Store.AddAudit(context.Background(), db.AuditEntry{
		Actor: actor, TaskID: ec.TaskID, AgentID: ec.AgentID, Tool: tool,
		Target: target, Command: command, Result: truncateStr(result, 2000),
		Status: status, Error: msg, DurationMs: time.Since(start).Milliseconds(),
	})
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func formatExec(res sandbox.ExecResult) string {
	out := fmt.Sprintf("exit_code=%d mode=%s duration_ms=%d\nstdout:\n%s", res.ExitCode, res.Mode, res.DurationMs, res.Stdout)
	if res.Stderr != "" {
		out += "\nstderr:\n" + res.Stderr
	}
	if res.Truncated {
		out += "\n[output truncated by sandbox]"
	}
	return out
}

func envMap(v any) map[string]string {
	out := map[string]string{}
	switch m := v.(type) {
	case map[string]any:
		for k, val := range m {
			out[k] = fmt.Sprint(val)
		}
	case map[string]string:
		for k, val := range m {
			out[k] = val
		}
	}
	return out
}

func compactArgv(argv []string) []string {
	out := make([]string, 0, len(argv))
	for _, a := range argv {
		if strings.TrimSpace(a) != "" {
			out = append(out, a)
		}
	}
	return out
}

var ddgLinkRe = regexp.MustCompile(`(?is)<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>`)
var tagRe = regexp.MustCompile(`(?s)<[^>]+>`)

func extractSearchResults(html string) string {
	matches := ddgLinkRe.FindAllStringSubmatch(html, 12)
	if len(matches) == 0 {
		clean := strings.TrimSpace(tagRe.ReplaceAllString(html, " "))
		clean = strings.Join(strings.Fields(clean), " ")
		return truncateStr(clean, 4000)
	}
	var out []string
	for _, m := range matches {
		title := strings.TrimSpace(tagRe.ReplaceAllString(m[2], ""))
		link := m[1]
		if strings.HasPrefix(link, "//duckduckgo.com/l/?uddg=") {
			if decoded, err := url.QueryUnescape(strings.TrimPrefix(link, "//duckduckgo.com/l/?uddg=")); err == nil {
				link = strings.Split(decoded, "&rut=")[0]
			}
		}
		out = append(out, fmt.Sprintf("- %s — %s", title, link))
	}
	return strings.Join(out, "\n")
}

func defaultStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
