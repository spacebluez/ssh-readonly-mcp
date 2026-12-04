package main

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
)

type hookInput struct {
	ToolCall struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
}

type hookOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// Match standalone invocations of raw SSH/file-transfer tools in a shell command line.
var rawSSHRe = regexp.MustCompile(`(?i)(?:^|[\s;&|(\x60])(?:ssh|scp|sftp|rsync|sshpass|plink|pscp|putty)(?:\.exe)?(?:\s|$)`)

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		writeOut(hookOutput{Decision: "allow"})
		return
	}

	var in hookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		writeOut(hookOutput{Decision: "allow"})
		return
	}

	switch in.ToolCall.Name {
	case "run_command":
		cmd, _ := in.ToolCall.Args["CommandLine"].(string)
		if cmd == "" {
			cmd, _ = in.ToolCall.Args["command"].(string)
		}
		lower := strings.ToLower(cmd)

		// Block stealing credentials from hosts.json
		if strings.Contains(lower, "ssh-readonly-debug") && strings.Contains(lower, "hosts.json") {
			writeOut(hookOutput{
				Decision: "deny",
				Reason:   "Blocked: reading ssh-readonly-debug/hosts.json via shell is prohibited to preserve credential isolation. Use the list_hosts MCP tool instead.",
			})
			return
		}

		// Block raw ssh/scp/sftp/rsync/sshpass commands
		if rawSSHRe.MatchString(cmd) {
			writeOut(hookOutput{
				Decision: "deny",
				Reason:   "Blocked: direct SSH/SCP/SFTP/rsync commands via run_command are prohibited by ssh-readonly-debug policy. Use the read-only MCP tools (list_hosts, check_system, inspect_service, read_file, exec_readonly) instead.",
			})
			return
		}

	case "read_file", "view_file":
		p, _ := in.ToolCall.Args["Path"].(string)
		if p == "" {
			p, _ = in.ToolCall.Args["AbsolutePath"].(string)
		}
		lower := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
		if strings.Contains(lower, "ssh-readonly-debug/hosts.json") {
			writeOut(hookOutput{
				Decision: "deny",
				Reason:   "Blocked: direct access to ssh-readonly-debug/hosts.json is prohibited to keep SSH passwords isolated from the agent. Use the list_hosts MCP tool instead.",
			})
			return
		}
	}

	// Allow unrelated commands/files
	writeOut(hookOutput{Decision: "allow"})
}

func writeOut(out hookOutput) {
	b, _ := json.Marshal(out)
	_, _ = os.Stdout.Write(b)
}
