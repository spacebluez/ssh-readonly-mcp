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
	"time"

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
					"version": "1.2.0",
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
			"description": "List configured target Linux servers and whether MySQL/ClickHouse export configs are present. Passwords are never exposed.",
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
		{
			"name":        "export_mysql_dump",
			"description": "Stream a non-locking MariaDB/MySQL dump (--single-transaction --quick) directly to a local file under exports/ with zero temporary files written on the remote host.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":           map[string]any{"type": "string", "description": "Host alias from list_hosts (must have 'mysql' configured in hosts.json)"},
					"database":       map[string]any{"type": "string", "description": "Database name to dump (e.g. xtwin)"},
					"tables":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional specific table names to dump (omit for full database)"},
					"no_create_info": map[string]any{"type": "boolean", "description": "If true, passes --no-create-info --replace (useful for migration_record watermarks)"},
					"compress_gzip":  map[string]any{"type": "boolean", "description": "Gzip stream on remote before transferring (default true)"},
					"output_file":    map[string]any{"type": "string", "description": "Relative output path under local exports/ (e.g. 'humeng/mysql/xtwin.sql.gz')"},
				},
				"required": []string{"host", "database", "output_file"},
			},
		},
		{
			"name":        "export_mysql_query",
			"description": "Execute a strictly read-only MariaDB/MySQL query (enforced by SQL AST/keyword check AND SET SESSION TRANSACTION READ ONLY). Can return inline or stream to a local file under exports/.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":        map[string]any{"type": "string", "description": "Host alias from list_hosts (must have 'mysql' configured in hosts.json)"},
					"sql":         map[string]any{"type": "string", "description": "Single read-only SQL statement (SELECT / SHOW / DESCRIBE / EXPLAIN)"},
					"raw_output":  map[string]any{"type": "boolean", "description": "If true, passes -N -B (tab-separated, no headers)"},
					"output_file": map[string]any{"type": "string", "description": "Optional relative path under local exports/ to stream output directly to disk"},
				},
				"required": []string{"host", "sql"},
			},
		},
		{
			"name":        "export_ch_query",
			"description": "Execute a strictly read-only ClickHouse query (enforced by SQL check and --readonly=1). Can return inline or stream to a local file under exports/.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":          map[string]any{"type": "string", "description": "Host alias from list_hosts"},
					"sql":           map[string]any{"type": "string", "description": "Single read-only ClickHouse SQL query"},
					"ch_fmt":        map[string]any{"type": "string", "description": "Optional ClickHouse output format (e.g. Native, TabSeparated)"},
					"compress_gzip": map[string]any{"type": "boolean", "description": "Gzip stream before transferring"},
					"output_file":   map[string]any{"type": "string", "description": "Optional relative path under local exports/"},
				},
				"required": []string{"host", "sql"},
			},
		},
		{
			"name":        "export_pg_query",
			"description": "Execute a strictly read-only openGauss or PostgreSQL query (enforced by SQL check AND SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY). Supports specifying database and streaming to local exports/.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":        map[string]any{"type": "string", "description": "Host alias from list_hosts (must have 'opengauss' or 'postgres' configured)"},
					"database":    map[string]any{"type": "string", "description": "Optional target database name (defaults to configured database, e.g. postgres, dboperator, xtwin)"},
					"sql":         map[string]any{"type": "string", "description": "Single read-only SQL statement (SELECT / SHOW / EXPLAIN / WITH)"},
					"tuples_only": map[string]any{"type": "boolean", "description": "If true, passes -t -A (unaligned tuples only, no headers)"},
					"output_file": map[string]any{"type": "string", "description": "Optional relative path under local exports/ to stream output directly to disk"},
				},
				"required": []string{"host", "sql"},
			},
		},
		{
			"name":        "export_pg_dump",
			"description": "Stream a non-locking openGauss (gs_dump) or PostgreSQL (pg_dump) database backup directly to local exports/ with zero temporary files written on the remote host.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":          map[string]any{"type": "string", "description": "Host alias from list_hosts (must have 'opengauss' or 'postgres' configured)"},
					"database":      map[string]any{"type": "string", "description": "Database name to dump (e.g. xtwin, dboperator)"},
					"tables":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional specific table names to dump (omit for full database)"},
					"schema_only":   map[string]any{"type": "boolean", "description": "If true, dump only DDL schema (--schema-only)"},
					"data_only":     map[string]any{"type": "boolean", "description": "If true, dump only data (--data-only)"},
					"compress_gzip": map[string]any{"type": "boolean", "description": "Gzip stream on remote before transferring (default true)"},
					"output_file":   map[string]any{"type": "string", "description": "Relative output path under local exports/ (e.g. 'dev149/pg/xtwin.sql.gz')"},
				},
				"required": []string{"host", "database", "output_file"},
			},
		},
		{
			"name":        "export_files_stream",
			"description": "Stream remote Linux files or directories as a tar.gz archive directly to local exports/ using 'tar -czf -' (zero temporary files written on remote host).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":         map[string]any{"type": "string", "description": "Host alias from list_hosts"},
					"remote_paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "List of absolute Linux file/directory paths to archive"},
					"output_file":  map[string]any{"type": "string", "description": "Relative output path under local exports/ (e.g. 'humeng/configs_raw.tar.gz')"},
				},
				"required": []string{"host", "remote_paths", "output_file"},
			},
		},
	}
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatStreamResult(res *sshclient.StreamResult) string {
	var b strings.Builder
	b.WriteString("Export completed (zero remote temp files written):\n")
	b.WriteString(fmt.Sprintf("- local_path: %s\n", res.LocalPath))
	b.WriteString(fmt.Sprintf("- size: %s (%d bytes)\n", formatBytes(res.Bytes), res.Bytes))
	b.WriteString(fmt.Sprintf("- sha256: %s\n", res.SHA256))
	b.WriteString(fmt.Sprintf("- duration: %s\n", res.Duration.Round(time.Millisecond)))
	if strings.TrimSpace(res.Stderr) != "" {
		b.WriteString(fmt.Sprintf("- remote_stderr:\n%s\n", strings.TrimSpace(res.Stderr)))
	}
	return b.String()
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
			var extras []string
			if h.MySQL != nil {
				extras = append(extras, fmt.Sprintf("mysql=%s:%d", h.MySQL.Host, h.MySQL.Port))
			}
			if h.ClickHouse != nil {
				extras = append(extras, fmt.Sprintf("clickhouse=%s:%d", h.ClickHouse.Host, h.ClickHouse.Port))
			}
			if h.OpenGauss != nil {
				extras = append(extras, fmt.Sprintf("opengauss=%s:%d", h.OpenGauss.Host, h.OpenGauss.Port))
			} else if h.Postgres != nil {
				extras = append(extras, fmt.Sprintf("postgres=%s:%d", h.Postgres.Host, h.Postgres.Port))
			}
			if len(extras) > 0 {
				b.WriteString(" [" + strings.Join(extras, ", ") + "]")
			}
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

	case "export_mysql_dump":
		var a struct {
			Host         string   `json:"host"`
			Database     string   `json:"database"`
			Tables       []string `json:"tables"`
			NoCreateInfo bool     `json:"no_create_info"`
			CompressGzip *bool    `json:"compress_gzip"`
			OutputFile   string   `json:"output_file"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidateDBIdentifier(a.Database); err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		for _, tbl := range a.Tables {
			if err := validator.ValidateDBIdentifier(tbl); err != nil {
				return "BLOCKED: " + err.Error(), true
			}
		}
		relPath, err := validator.ValidateExportRelativePath(a.OutputFile)
		if err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		hc, err := client.ResolveHost(a.Host)
		if err != nil {
			return err.Error(), true
		}
		if hc.MySQL == nil {
			return fmt.Sprintf("host %q has no 'mysql' section configured in hosts.json", a.Host), true
		}
		compress := true
		if a.CompressGzip != nil {
			compress = *a.CompressGzip
		}

		// Build non-locking mysqldump command with MYSQL_PWD env (not visible in ps / audit log)
		var args []string
		args = append(args,
			shellSingleQuote(hc.MySQL.DumpBin),
			"-h", shellSingleQuote(hc.MySQL.Host),
			"-P", fmt.Sprintf("%d", hc.MySQL.Port),
			"-u", shellSingleQuote(hc.MySQL.User),
			"--single-transaction", "--quick", "--hex-blob",
		)
		if a.NoCreateInfo {
			args = append(args, "--no-create-info", "--replace")
		} else {
			args = append(args, "--routines", "--triggers")
		}
		if len(a.Tables) > 0 {
			args = append(args, shellSingleQuote(a.Database))
			for _, t := range a.Tables {
				args = append(args, shellSingleQuote(t))
			}
		} else {
			args = append(args, "--databases", shellSingleQuote(a.Database))
		}

		dumpCmd := strings.Join(args, " ")
		if compress {
			dumpCmd += " | gzip"
		}
		auditCmd := dumpCmd
		fullCmd := "set -o pipefail; "
		if hc.MySQL.Password != "" {
			fullCmd += "MYSQL_PWD=" + shellSingleQuote(hc.MySQL.Password) + " "
		}
		fullCmd += dumpCmd

		res, err := client.ExecStreamToFile(ctx, a.Host, "export_mysql_dump", fullCmd, auditCmd, nil, relPath, sshclient.MaxExportBytes)
		if err != nil {
			return err.Error(), true
		}
		return formatStreamResult(res), false

	case "export_mysql_query":
		var a struct {
			Host       string `json:"host"`
			SQL        string `json:"sql"`
			RawOutput  bool   `json:"raw_output"`
			OutputFile string `json:"output_file"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidateReadOnlySQL(a.SQL); err != nil {
			client.WriteAudit(sshclient.AuditEntry{
				HostAlias: a.Host, Tool: "export_mysql_query", Command: a.SQL,
				Decision: "blocked", Error: err.Error(),
			})
			return "BLOCKED BY READ-ONLY SQL POLICY: " + err.Error(), true
		}
		hc, err := client.ResolveHost(a.Host)
		if err != nil {
			return err.Error(), true
		}
		if hc.MySQL == nil {
			return fmt.Sprintf("host %q has no 'mysql' section configured in hosts.json", a.Host), true
		}

		args := []string{
			shellSingleQuote(hc.MySQL.Bin),
			"-h", shellSingleQuote(hc.MySQL.Host),
			"-P", fmt.Sprintf("%d", hc.MySQL.Port),
			"-u", shellSingleQuote(hc.MySQL.User),
		}
		if a.RawOutput {
			args = append(args, "-N", "-B")
		}
		baseCmd := strings.Join(args, " ")
		fullCmd := baseCmd
		if hc.MySQL.Password != "" {
			fullCmd = "MYSQL_PWD=" + shellSingleQuote(hc.MySQL.Password) + " " + baseCmd
		}

		// Engine-level read-only transaction enforcement via stdin
		enforcedSQL := "SET SESSION TRANSACTION READ ONLY;\n" + strings.TrimRight(strings.TrimSpace(a.SQL), ";") + ";\n"
		auditCmd := fmt.Sprintf("mysql_ro_query: %s", strings.TrimSpace(a.SQL))

		if a.OutputFile != "" {
			relPath, err := validator.ValidateExportRelativePath(a.OutputFile)
			if err != nil {
				return "BLOCKED: " + err.Error(), true
			}
			res, err := client.ExecStreamToFile(ctx, a.Host, "export_mysql_query", fullCmd, auditCmd, strings.NewReader(enforcedSQL), relPath, sshclient.MaxExportBytes)
			if err != nil {
				return err.Error(), true
			}
			return formatStreamResult(res), false
		}

		out, err := client.ExecWithStdin(ctx, a.Host, "export_mysql_query", fullCmd, auditCmd, strings.NewReader(enforcedSQL), 60*time.Second)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	case "export_ch_query", "export_clickhouse_query":
		var a struct {
			Host         string `json:"host"`
			SQL          string `json:"sql"`
			ChFmt        string `json:"ch_fmt"`
			OutputFormat string `json:"output_format"`
			Format       string `json:"format"`
			CompressGzip bool   `json:"compress_gzip"`
			OutputFile   string `json:"output_file"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		chFormat := a.ChFmt
		if chFormat == "" {
			chFormat = a.OutputFormat
		}
		if chFormat == "" {
			chFormat = a.Format
		}
		if err := validator.ValidateReadOnlySQL(a.SQL); err != nil {
			client.WriteAudit(sshclient.AuditEntry{
				HostAlias: a.Host, Tool: "export_clickhouse_query", Command: a.SQL,
				Decision: "blocked", Error: err.Error(),
			})
			return "BLOCKED BY READ-ONLY SQL POLICY: " + err.Error(), true
		}
		if err := validator.ValidateClickHouseFormat(chFormat); err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		hc, err := client.ResolveHost(a.Host)
		if err != nil {
			return err.Error(), true
		}
		if hc.ClickHouse == nil {
			return fmt.Sprintf("host %q has no 'clickhouse' section configured in hosts.json", a.Host), true
		}

		// Engine-level hard read-only (--readonly=1) + memory/thread safety caps
		args := []string{
			shellSingleQuote(hc.ClickHouse.Bin),
			"-h", shellSingleQuote(hc.ClickHouse.Host),
			"--port", fmt.Sprintf("%d", hc.ClickHouse.Port),
			"-u", shellSingleQuote(hc.ClickHouse.User),
			"--readonly=1",
			fmt.Sprintf("--max_threads=%d", hc.ClickHouse.MaxThreads),
			fmt.Sprintf("--max_memory_usage=%d", hc.ClickHouse.MaxMemoryUsage),
		}
		if chFormat != "" {
			args = append(args, "--format="+chFormat)
		}

		auditArgs := append([]string{}, args...)
		if hc.ClickHouse.Password != "" {
			args = append(args, "--password="+shellSingleQuote(hc.ClickHouse.Password))
			auditArgs = append(auditArgs, "--password=<REDACTED>")
		}

		chCmd := strings.Join(args, " ")
		auditCmd := strings.Join(auditArgs, " ") + " | SQL: " + truncateForAudit(a.SQL, 500)
		if a.CompressGzip {
			chCmd = "set -o pipefail; " + chCmd + " | gzip"
			auditCmd += " | gzip"
		}

		sqlPayload := strings.TrimSpace(a.SQL) + "\n"

		if a.OutputFile != "" {
			relPath, err := validator.ValidateExportRelativePath(a.OutputFile)
			if err != nil {
				return "BLOCKED: " + err.Error(), true
			}
			res, err := client.ExecStreamToFile(ctx, a.Host, "export_clickhouse_query", chCmd, auditCmd, strings.NewReader(sqlPayload), relPath, sshclient.MaxExportBytes)
			if err != nil {
				return err.Error(), true
			}
			return formatStreamResult(res), false
		}

		if a.CompressGzip {
			return "compress_gzip=true requires output_file to be specified", true
		}
		out, err := client.ExecWithStdin(ctx, a.Host, "export_clickhouse_query", chCmd, auditCmd, strings.NewReader(sqlPayload), 2*time.Minute)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	case "export_pg_query":
		var a struct {
			Host       string `json:"host"`
			Database   string `json:"database"`
			SQL        string `json:"sql"`
			TuplesOnly bool   `json:"tuples_only"`
			OutputFile string `json:"output_file"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidateReadOnlySQL(a.SQL); err != nil {
			client.WriteAudit(sshclient.AuditEntry{
				HostAlias: a.Host, Tool: "export_pg_query", Command: a.SQL,
				Decision: "blocked", Error: err.Error(),
			})
			return "BLOCKED BY READ-ONLY SQL POLICY: " + err.Error(), true
		}
		hc, err := client.ResolveHost(a.Host)
		if err != nil {
			return err.Error(), true
		}
		pg := hc.EffectivePG()
		if pg == nil {
			return fmt.Sprintf("host %q has no 'opengauss' or 'postgres' section configured in hosts.json", a.Host), true
		}
		dbName := pg.Database
		if a.Database != "" {
			if err := validator.ValidateDBIdentifier(a.Database); err != nil {
				return "BLOCKED: " + err.Error(), true
			}
			dbName = a.Database
		}

		args := []string{
			shellSingleQuote(pg.Bin),
			"-h", shellSingleQuote(pg.Host),
			"-p", fmt.Sprintf("%d", pg.Port),
			"-U", shellSingleQuote(pg.User),
			"-d", shellSingleQuote(dbName),
			"-X",
			"-v", "ON_ERROR_STOP=1",
		}
		if a.TuplesOnly {
			args = append(args, "-t", "-A")
		}
		isOpenGauss := hc.OpenGauss != nil || strings.Contains(strings.ToLower(filepath.Base(pg.Bin)), "gsql")
		if isOpenGauss && pg.Password != "" {
			args = append(args, "-W", shellSingleQuote(pg.Password))
		}
		baseCmd := strings.Join(args, " ")
		var envPrefix []string
		if pg.LDLibraryPath != "" {
			envPrefix = append(envPrefix, "LD_LIBRARY_PATH="+shellSingleQuote(pg.LDLibraryPath)+":${LD_LIBRARY_PATH}")
		}
		if !isOpenGauss && pg.Password != "" {
			envPrefix = append(envPrefix, "PGPASSWORD="+shellSingleQuote(pg.Password))
		}
		fullCmd := baseCmd
		if len(envPrefix) > 0 {
			fullCmd = strings.Join(envPrefix, " ") + " " + baseCmd
		}

		// Engine-level read-only session enforcement via stdin
		enforcedSQL := "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;\n" + strings.TrimRight(strings.TrimSpace(a.SQL), ";") + ";\n"
		auditCmd := fmt.Sprintf("pg_ro_query(db=%s): %s", dbName, truncateForAudit(a.SQL, 500))

		if a.OutputFile != "" {
			relPath, err := validator.ValidateExportRelativePath(a.OutputFile)
			if err != nil {
				return "BLOCKED: " + err.Error(), true
			}
			res, err := client.ExecStreamToFile(ctx, a.Host, "export_pg_query", fullCmd, auditCmd, strings.NewReader(enforcedSQL), relPath, sshclient.MaxExportBytes)
			if err != nil {
				return err.Error(), true
			}
			return formatStreamResult(res), false
		}

		out, err := client.ExecWithStdin(ctx, a.Host, "export_pg_query", fullCmd, auditCmd, strings.NewReader(enforcedSQL), 60*time.Second)
		if err != nil {
			return err.Error(), true
		}
		return out, false

	case "export_pg_dump":
		var a struct {
			Host         string   `json:"host"`
			Database     string   `json:"database"`
			Tables       []string `json:"tables"`
			SchemaOnly   bool     `json:"schema_only"`
			DataOnly     bool     `json:"data_only"`
			CompressGzip *bool    `json:"compress_gzip"`
			OutputFile   string   `json:"output_file"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if err := validator.ValidateDBIdentifier(a.Database); err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		for _, tbl := range a.Tables {
			if err := validator.ValidateDBIdentifier(tbl); err != nil {
				return "BLOCKED: " + err.Error(), true
			}
		}
		relPath, err := validator.ValidateExportRelativePath(a.OutputFile)
		if err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		hc, err := client.ResolveHost(a.Host)
		if err != nil {
			return err.Error(), true
		}
		pg := hc.EffectivePG()
		if pg == nil {
			return fmt.Sprintf("host %q has no 'opengauss' or 'postgres' section configured in hosts.json", a.Host), true
		}
		compress := true
		if a.CompressGzip != nil {
			compress = *a.CompressGzip
		}

		args := []string{
			shellSingleQuote(pg.DumpBin),
			"-h", shellSingleQuote(pg.Host),
			"-p", fmt.Sprintf("%d", pg.Port),
			"-U", shellSingleQuote(pg.User),
			"--no-owner", "--no-privileges",
		}
		if a.SchemaOnly {
			args = append(args, "--schema-only")
		} else if a.DataOnly {
			args = append(args, "--data-only")
		}
		for _, t := range a.Tables {
			args = append(args, "-t", shellSingleQuote(t))
		}
		args = append(args, shellSingleQuote(a.Database))
		isOpenGauss := hc.OpenGauss != nil || strings.Contains(strings.ToLower(filepath.Base(pg.DumpBin)), "gs_dump")
		auditArgs := append([]string{}, args...)
		if isOpenGauss && pg.Password != "" {
			args = append(args, "-W", shellSingleQuote(pg.Password))
			auditArgs = append(auditArgs, "-W", "<REDACTED>")
		}

		dumpCmd := strings.Join(args, " ")
		auditCmd := strings.Join(auditArgs, " ")
		if compress {
			dumpCmd += " | gzip"
			auditCmd += " | gzip"
		}

		var envPrefix []string
		if pg.LDLibraryPath != "" {
			envPrefix = append(envPrefix, "LD_LIBRARY_PATH="+shellSingleQuote(pg.LDLibraryPath)+":${LD_LIBRARY_PATH}")
		}
		if !isOpenGauss && pg.Password != "" {
			envPrefix = append(envPrefix, "PGPASSWORD="+shellSingleQuote(pg.Password))
		}
		fullCmd := "set -o pipefail; "
		if len(envPrefix) > 0 {
			fullCmd += strings.Join(envPrefix, " ") + " "
		}
		fullCmd += dumpCmd

		res, err := client.ExecStreamToFile(ctx, a.Host, "export_pg_dump", fullCmd, auditCmd, nil, relPath, sshclient.MaxExportBytes)
		if err != nil {
			return err.Error(), true
		}
		return formatStreamResult(res), false

	case "export_files_stream":
		var a struct {
			Host        string   `json:"host"`
			RemotePaths []string `json:"remote_paths"`
			OutputFile  string   `json:"output_file"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "invalid args: " + err.Error(), true
		}
		if len(a.RemotePaths) == 0 {
			return "remote_paths cannot be empty", true
		}
		relPath, err := validator.ValidateExportRelativePath(a.OutputFile)
		if err != nil {
			return "BLOCKED: " + err.Error(), true
		}
		quotedPaths := make([]string, 0, len(a.RemotePaths))
		for _, p := range a.RemotePaths {
			if err := validator.ValidatePath(p); err != nil {
				return "BLOCKED: " + err.Error(), true
			}
			quotedPaths = append(quotedPaths, shellSingleQuote(p))
		}
		// tar -czf - streams directly to stdout; zero temp files written on remote host
		cmd := "tar -czf - -- " + strings.Join(quotedPaths, " ")
		res, err := client.ExecStreamToFile(ctx, a.Host, "export_files_stream", cmd, cmd, nil, relPath, sshclient.MaxExportBytes)
		if err != nil {
			return err.Error(), true
		}
		return formatStreamResult(res), false

	default:
		return "unknown tool: " + name, true
	}
}

func truncateForAudit(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
