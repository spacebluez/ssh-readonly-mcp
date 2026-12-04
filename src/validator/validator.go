package validator

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// allowedCommands is the strict allowlist of read-only Linux troubleshooting commands.
// Commands with arbitrary write or code-execution capabilities (awk, sed, find, xargs,
// tee, curl, wget, python, perl, sh, bash, vim, rm, mv, cp, etc.) are intentionally excluded.
var allowedCommands = map[string]bool{
	// File viewing & metadata
	"cat": true, "head": true, "tail": true, "less": true, "more": true,
	"wc": true, "ls": true, "ll": true, "stat": true, "file": true,
	"readlink": true, "realpath": true, "du": true, "md5sum": true,
	"sha256sum": true, "diff": true, "zcat": true, "zgrep": true,
	// Text filtering & formatting (pure read-only)
	"grep": true, "egrep": true, "fgrep": true, "rg": true,
	"cut": true, "sort": true, "uniq": true, "tr": true, "column": true, "jq": true,
	// System, CPU, memory, disk, process
	"ps": true, "top": true, "uptime": true, "free": true, "vmstat": true,
	"iostat": true, "mpstat": true, "sar": true, "df": true, "lsblk": true,
	"lscpu": true, "uname": true, "hostname": true, "date": true, "whoami": true,
	"id": true, "env": true, "printenv": true, "dmesg": true, "lsof": true,
	"sysctl": true, "ulimit": true, "who": true, "w": true, "last": true,
	// Network diagnostics (read-only)
	"ss": true, "netstat": true, "ip": true, "ifconfig": true, "route": true,
	"dig": true, "nslookup": true, "ping": true, "traceroute": true, "mtr": true,
	// Services, logs, containers (subcommand-restricted below)
	"systemctl": true, "journalctl": true, "docker": true, "crictl": true, "nginx": true,
	// Utility
	"echo": true, "printf": true, "true": true, "false": true, "which": true,
}

var systemctlReadOnlySubs = map[string]bool{
	"status": true, "is-active": true, "is-enabled": true, "is-failed": true,
	"list-units": true, "list-unit-files": true, "list-sockets": true,
	"list-timers": true, "cat": true, "show": true, "list-dependencies": true,
}

var dockerReadOnlySubs = map[string]bool{
	"ps": true, "logs": true, "inspect": true, "stats": true,
	"images": true, "info": true, "version": true, "top": true, "port": true,
	"network": true, "volume": true,
}

var ipMutatingActions = map[string]bool{
	"add": true, "del": true, "delete": true, "set": true,
	"change": true, "replace": true, "flush": true, "append": true,
}

var safeServiceRe = regexp.MustCompile(`^[a-zA-Z0-9_@.:-]+$`)

// ValidateServiceName checks that a systemd unit name has no shell metacharacters.
func ValidateServiceName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("invalid service name length")
	}
	if !safeServiceRe.MatchString(name) {
		return fmt.Errorf("service name %q contains disallowed characters", name)
	}
	return nil
}

// ValidatePath checks that a remote file path is absolute and free of traversal or control chars.
func ValidatePath(p string) error {
	if p == "" || len(p) > 512 {
		return fmt.Errorf("invalid path length")
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be an absolute Linux path starting with /", p)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("path contains control characters")
	}
	cleaned := filepath.ToSlash(filepath.Clean(p))
	if strings.Contains(p, "..") || !strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("path traversal '..' is not allowed")
	}
	return nil
}

// ValidateReadOnlyCommand parses a bash command into an AST and verifies it is strictly read-only.
func ValidateReadOnlyCommand(cmd string) error {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return fmt.Errorf("empty command")
	}
	if len(trimmed) > 2048 {
		return fmt.Errorf("command exceeds maximum length (2048 bytes)")
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(trimmed), "cmd")
	if err != nil {
		return fmt.Errorf("failed to parse shell syntax: %w", err)
	}
	if len(file.Stmts) == 0 {
		return fmt.Errorf("no statements found")
	}

	for _, stmt := range file.Stmts {
		if err := validateStmt(stmt); err != nil {
			return err
		}
	}
	return nil
}

func validateStmt(stmt *syntax.Stmt) error {
	if stmt == nil {
		return nil
	}
	if stmt.Background {
		return fmt.Errorf("background execution (&) is not allowed")
	}
	if stmt.Coprocess {
		return fmt.Errorf("coprocess execution is not allowed")
	}
	for _, redir := range stmt.Redirs {
		if err := validateRedir(redir); err != nil {
			return err
		}
	}
	if stmt.Cmd == nil {
		return fmt.Errorf("empty statement command is not allowed")
	}
	return validateCommand(stmt.Cmd)
}

func validateRedir(redir *syntax.Redirect) error {
	fd := ""
	if redir.N != nil {
		fd = redir.N.Value
	}
	target := ""
	if redir.Word != nil {
		target = wordToLiteral(redir.Word)
	}
	if fd == "2" && redir.Op == syntax.RdrOut && target == "/dev/null" {
		return nil
	}
	if fd == "2" && redir.Op == syntax.DplOut && target == "1" {
		return nil
	}
	return fmt.Errorf("redirection (%s %s) is blocked in read-only mode (only 2>/dev/null and 2>&1 are allowed)", redir.Op.String(), target)
}

func validateCommand(cmd syntax.Command) error {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return validateCallExpr(c)
	case *syntax.BinaryCmd:
		if c.Op != syntax.Pipe && c.Op != syntax.AndStmt && c.Op != syntax.OrStmt {
			return fmt.Errorf("binary operator %q is not allowed", c.Op.String())
		}
		if err := validateStmt(c.X); err != nil {
			return err
		}
		return validateStmt(c.Y)
	default:
		return fmt.Errorf("shell construct %T is not allowed in read-only mode", cmd)
	}
}

func validateCallExpr(call *syntax.CallExpr) error {
	if len(call.Assigns) > 0 {
		return fmt.Errorf("variable assignments are not allowed in read-only mode")
	}
	if len(call.Args) == 0 {
		return fmt.Errorf("empty command call")
	}

	args := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		if err := checkWordSafe(w); err != nil {
			return err
		}
		args = append(args, wordToLiteral(w))
	}

	bin := args[0]
	base := bin
	if strings.Contains(bin, "/") {
		dir := filepath.ToSlash(filepath.Dir(bin))
		if dir != "/bin" && dir != "/usr/bin" && dir != "/sbin" && dir != "/usr/sbin" {
			return fmt.Errorf("custom binary path %q is not allowed", bin)
		}
		base = filepath.Base(bin)
	}

	if !allowedCommands[base] {
		return fmt.Errorf("command %q is not in the read-only allowlist", base)
	}

	return validateCommandArgs(base, args[1:])
}

func checkWordSafe(w *syntax.Word) error {
	var blockErr error
	syntax.Walk(w, func(node syntax.Node) bool {
		if blockErr != nil {
			return false
		}
		switch node.(type) {
		case *syntax.CmdSubst:
			blockErr = fmt.Errorf("command substitution $(...) or `...` is not allowed")
			return false
		case *syntax.ProcSubst:
			blockErr = fmt.Errorf("process substitution <(...) / >(...) is not allowed")
			return false
		case *syntax.ArithmExp:
			blockErr = fmt.Errorf("arithmetic expansion $((...)) is not allowed")
			return false
		case *syntax.ParamExp:
			blockErr = fmt.Errorf("variable expansion $VAR is not allowed in read-only mode")
			return false
		}
		return true
	})
	return blockErr
}

func wordToLiteral(w *syntax.Word) string {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func validateCommandArgs(cmd string, args []string) error {
	switch cmd {
	case "systemctl":
		sub := firstNonFlagArg(args)
		if !systemctlReadOnlySubs[sub] {
			return fmt.Errorf("systemctl subcommand %q is not allowed (read-only only)", sub)
		}
	case "docker", "crictl":
		sub := firstNonFlagArg(args)
		if !dockerReadOnlySubs[sub] {
			return fmt.Errorf("%s subcommand %q is not allowed (read-only only)", cmd, sub)
		}
		if sub == "network" || sub == "volume" {
			sub2 := nthNonFlagArg(args, 1)
			if sub2 != "ls" && sub2 != "inspect" {
				return fmt.Errorf("%s %s %q is not allowed (only ls/inspect)", cmd, sub, sub2)
			}
		}
	case "nginx":
		for _, a := range args {
			if a == "-s" {
				return fmt.Errorf("nginx -s (signal/reload/stop) is not allowed")
			}
		}
		hasSafeFlag := false
		for _, a := range args {
			if a == "-t" || a == "-T" || a == "-v" || a == "-V" {
				hasSafeFlag = true
			}
		}
		if !hasSafeFlag {
			return fmt.Errorf("nginx is only allowed with -t, -T, -v, or -V")
		}
	case "ip":
		for _, a := range args {
			if ipMutatingActions[a] {
				return fmt.Errorf("ip action %q is not allowed in read-only mode", a)
			}
		}
	case "dmesg":
		for _, a := range args {
			if a == "-c" || a == "-C" || a == "--clear" || a == "--read-clear" {
				return fmt.Errorf("dmesg clear flag %q is not allowed", a)
			}
		}
	case "sysctl":
		for _, a := range args {
			if a == "-w" || a == "--write" || a == "-p" || a == "--load" || strings.Contains(a, "=") {
				return fmt.Errorf("sysctl write option %q is not allowed", a)
			}
		}
	case "ifconfig", "route":
		for _, a := range args {
			if a == "add" || a == "del" || a == "up" || a == "down" || a == "mtu" {
				return fmt.Errorf("%s mutating arg %q is not allowed", cmd, a)
			}
		}
	case "journalctl":
		for _, a := range args {
			if strings.HasPrefix(a, "--vacuum") || a == "--rotate" || a == "--flush" || a == "--relinquish-var" || a == "-f" || a == "--follow" {
				return fmt.Errorf("journalctl flag %q is not allowed (no mutations or infinite follow)", a)
			}
		}
	case "tail":
		for _, a := range args {
			if a == "-f" || a == "-F" || a == "--follow" {
				return fmt.Errorf("tail -f/--follow is not allowed (use -n to read bounded lines)")
			}
		}
	case "top":
		hasBatch := false
		for _, a := range args {
			if a == "-b" || strings.HasPrefix(a, "-b") {
				hasBatch = true
			}
		}
		if !hasBatch {
			return fmt.Errorf("top must be run in batch mode (-b -n 1) to avoid hanging")
		}
	case "ping":
		hasCount := false
		for _, a := range args {
			if a == "-c" {
				hasCount = true
			}
		}
		if !hasCount {
			return fmt.Errorf("ping must specify -c <count> to avoid hanging")
		}
	case "sort":
		for _, a := range args {
			if a == "-o" || strings.HasPrefix(a, "--output") {
				return fmt.Errorf("sort output file flag %q is not allowed", a)
			}
		}
	}
	return nil
}

func firstNonFlagArg(args []string) string {
	return nthNonFlagArg(args, 0)
}

func nthNonFlagArg(args []string, n int) string {
	idx := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if idx == n {
			return a
		}
		idx++
	}
	return ""
}
