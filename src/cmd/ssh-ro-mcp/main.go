package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ssh-readonly-debug/sshclient"
	"ssh-readonly-debug/validator"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func resolvePluginRoot() string {
	if root := os.Getenv("PLUGIN_ROOT"); root != "" {
		return root
	}
	exe, err := os.Executable()
	if err == nil {
		return filepath.Dir(filepath.Dir(exe))
	}
	return "."
}

func main() {
	client := sshclient.New(resolvePluginRoot())
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := handleRequest(client, req)
		_ = enc.Encode(resp)
	}
}

func handleRequest(client *sshclient.Client, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := p.ProtocolVersion
		if ver == "" {
			ver = "2024-11-05"
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "ssh-readonly-debug",
					"version": "1.0.0",
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefinitions()}}
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}
		}
		text, isErr := executeTool(client, params.Name, params.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_hosts",
			"description": "List configured target Linux servers (aliases, IPs, ports, users, descriptions). Passwords are never exposed.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "check_system",
			"description": "Run a fixed read-only health snapshot on a Linux host (uptime, memory, disk, top CPU/MEM processes, listening ports).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host": map[string]any{"type": "string", "description": "Host alias from list_hosts"},
				},
				"required": []string{"host"},
			},
		},
		{
			"name":        "inspect_service",
			"description": "Inspect a systemd service status and recent journalctl logs (strictly read-only).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":         map[string]any{"type": "string", "description": "Host alias from list_hosts"},
					"service_name": map[string]any{"type": "string", "description": "systemd unit name (e.g. nginx, docker, myapp.service)"},
					"log_lines":    map[string]any{"type": "integer", "description": "Number of recent journalctl lines to fetch (default 100, max 500)"},
				},
				"required": []string{"host", "service_name"},
			},
		},
		{
			"name":        "read_file",
			"description": "Read a remote Linux log or config file (strictly read-only). Supports tail lines and optional grep filter.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":         map[string]any{"type": "string", "description": "Host alias from list_hosts"},
					"path":         map[string]any{"type": "string", "description": "Absolute Linux path (e.g. /var/log/nginx/error.log)"},
					"tail_lines":   map[string]any{"type": "integer", "description": "Number of trailing lines to read (default 100, max 1000)"},
					"grep_pattern": map[string]any{"type": "string", "description": "Optional fixed-string grep filter (case-insensitive)"},
				},
				"required": []string{"host", "path"},
			},
		},
		{
			"name":        "exec_readonly",
			"description": "Execute a read-only Linux diagnostic command validated by a strict Bash AST allowlist. Mutations, redirections, command substitutions, and non-allowlisted commands are hard-blocked and audited.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":    map[string]any{"type": "string", "description": "Host alias from list_hosts"},
					"command": map[string]any{"type": "string", "description": "Read-only Linux command (e.g. 'ps aux | grep java', 'ss -tulnp', 'df -h')"},
				},
				"required": []string{"host", "command"},
			},
		},
	}
}

func executeTool(client *sshclient.Client, name string, rawArgs json.RawMessage) (string, bool) {
	ctx := context.Background()
	switch name {
	case "list_hosts":
		hf, err := client.LoadHosts()
		if err != nil {
			return err.Error(), true
		}
		if len(hf.Hosts) == 0 {
			return "No hosts configured in hosts.json yet.", false
		}
		aliases := make([]string, 0, len(hf.Hosts))
		for k := range hf.Hosts {
			aliases = append(aliases, k)
		}
		sort.Strings(aliases)
		var b strings.Builder
		b.WriteString("Configured target hosts (credentials hidden):\n")
		for _, a := range aliases {
			h := hf.Hosts[a]
			port := h.Port
			if port == 0 {
				port = 22
			}
			b.WriteString(fmt.Sprintf("- %s: %s@%s:%d", a, h.User, h.Host, port))
			if h.Description != "" {
				b.WriteString(" — " + h.Description)
			}
			b.WriteString("\n")
		}
		return b.String(), false

	case "check_system":
		var a struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		cmd := strings.Join([]string{
			"echo '=== HOST & UPTIME ==='; uname -a; uptime",
			"echo '=== MEMORY ==='; free -h",
			"echo '=== DISK ==='; df -hT",
			"echo '=== TOP CPU ==='; ps -eo pid,ppid,user,%cpu,%mem,stat,cmd --sort=-%cpu | head -n 12",
			"echo '=== TOP MEM ==='; ps -eo pid,ppid,user,%cpu,%mem,stat,cmd --sort=-%mem | head -n 12",
			"echo '=== LISTENING PORTS ==='; (ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | head -n 30",
		}, "; ")
		out, err := client.Exec(ctx, a.Host, "check_system", cmd)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	case "inspect_service":
		var a struct {
			Host        string `json:"host"`
			ServiceName string `json:"service_name"`
			LogLines    int    `json:"log_lines"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidateServiceName(a.ServiceName); err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		lines := a.LogLines
		if lines <= 0 {
			lines = 100
		}
		if lines > 500 {
			lines = 500
		}
		svc := shellSingleQuote(a.ServiceName)
		cmd := fmt.Sprintf("echo '=== SYSTEMCTL STATUS ==='; systemctl status %s --no-pager -l 2>&1; echo '=== RECENT JOURNAL ==='; journalctl -u %s -n %d --no-pager 2>&1", svc, svc, lines)
		out, err := client.Exec(ctx, a.Host, "inspect_service", cmd)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	case "read_file":
		var a struct {
			Host        string `json:"host"`
			Path        string `json:"path"`
			TailLines   int    `json:"tail_lines"`
			GrepPattern string `json:"grep_pattern"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidatePath(a.Path); err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		lines := a.TailLines
		if lines <= 0 {
			lines = 100
		}
		if lines > 1000 {
			lines = 1000
		}
		quotedPath := shellSingleQuote(a.Path)
		var cmd string
		if a.GrepPattern != "" {
			cmd = fmt.Sprintf("grep -inF -- %s %s | tail -n %d", shellSingleQuote(a.GrepPattern), quotedPath, lines)
		} else {
			cmd = fmt.Sprintf("tail -n %d -- %s", lines, quotedPath)
		}
		out, err := client.Exec(ctx, a.Host, "read_file", cmd)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	case "exec_readonly":
		var a struct {
			Host    string `json:"host"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidateReadOnlyCommand(a.Command); err != nil {
			client.WriteAudit(sshclient.AuditEntry{
				HostAlias: a.Host,
				Tool:      "exec_readonly",
				Command:   a.Command,
				Decision:  "blocked",
				Error:     err.Error(),
			})
			return fmt.Sprintf("BLOCKED BY READ-ONLY AST POLICY: %v", err), true
		}
		out, err := client.Exec(ctx, a.Host, "exec_readonly", a.Command)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	default:
		return "unknown tool: " + name, true
	}
}
