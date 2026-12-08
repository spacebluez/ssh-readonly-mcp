package sshclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	MaxOutputBytes = 64 * 1024               // 64KB cap for inline tool outputs
	MaxExportBytes = 2 * 1024 * 1024 * 1024  // 2GB cap for streaming local exports
	DefaultTimeout = 15 * time.Second
	ExportTimeout  = 30 * time.Minute
)

type MySQLConfig struct {
	Bin         string `json:"bin,omitempty"`
	DumpBin     string `json:"dump_bin,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Password    string `json:"password,omitempty"`
	PasswordEnv string `json:"password_env,omitempty"`
}

type ClickHouseConfig struct {
	Bin            string `json:"bin,omitempty"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	Password       string `json:"password,omitempty"`
	PasswordEnv    string `json:"password_env,omitempty"`
	MaxThreads     int    `json:"max_threads,omitempty"`
	MaxMemoryUsage int64  `json:"max_memory_usage,omitempty"`
}

type PGConfig struct {
	Bin           string `json:"bin,omitempty"`
	DumpBin       string `json:"dump_bin,omitempty"`
	LDLibraryPath string `json:"ld_library_path,omitempty"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	Password      string `json:"password,omitempty"`
	PasswordEnv   string `json:"password_env,omitempty"`
	Database      string `json:"database,omitempty"`
}

type HostConfig struct {
	Host        string            `json:"host"`
	Port        int               `json:"port"`
	User        string            `json:"user"`
	Password    string            `json:"password,omitempty"`
	PasswordEnv string            `json:"password_env,omitempty"`
	Description string            `json:"description,omitempty"`
	MySQL       *MySQLConfig      `json:"mysql,omitempty"`
	ClickHouse  *ClickHouseConfig `json:"clickhouse,omitempty"`
	OpenGauss   *PGConfig         `json:"opengauss,omitempty"`
	Postgres    *PGConfig         `json:"postgres,omitempty"`
}

// EffectivePG returns the configured OpenGauss or Postgres section (OpenGauss preferred if both set).
func (h HostConfig) EffectivePG() *PGConfig {
	if h.OpenGauss != nil {
		return h.OpenGauss
	}
	return h.Postgres
}

type HostsFile struct {
	Hosts map[string]HostConfig `json:"hosts"`
}

type AuditEntry struct {
	Timestamp string `json:"timestamp"`
	HostAlias string `json:"host_alias"`
	Target    string `json:"target"`
	Tool      string `json:"tool"`
	Command   string `json:"command"`
	Decision  string `json:"decision"`
	Error     string `json:"error,omitempty"`
	Duration  string `json:"duration,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	LocalFile string `json:"local_file,omitempty"`
}

type StreamResult struct {
	LocalPath string
	Bytes     int64
	SHA256    string
	Duration  time.Duration
	Stderr    string
}

type Client struct {
	PluginRoot string
	HostsPath  string
	AuditPath  string
	ExportsDir string
}

func New(pluginRoot string) *Client {
	return &Client{
		PluginRoot: pluginRoot,
		HostsPath:  filepath.Join(pluginRoot, "hosts.json"),
		AuditPath:  filepath.Join(pluginRoot, "logs", "audit.jsonl"),
		ExportsDir: filepath.Join(pluginRoot, "exports"),
	}
}

func (c *Client) LoadHosts() (*HostsFile, error) {
	data, err := os.ReadFile(c.HostsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read hosts config at %s (copy hosts.example.json to hosts.json and fill in your servers): %w", c.HostsPath, err)
	}
	// Strip UTF-8 BOM if saved by Windows PowerShell 5.1 / Notepad
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var hf HostsFile
	if err := json.Unmarshal(data, &hf); err != nil {
		return nil, fmt.Errorf("invalid hosts.json format: %w", err)
	}
	if hf.Hosts == nil {
		hf.Hosts = map[string]HostConfig{}
	}
	return &hf, nil
}

func (c *Client) ResolveHost(alias string) (HostConfig, error) {
	hf, err := c.LoadHosts()
	if err != nil {
		return HostConfig{}, err
	}
	hc, ok := hf.Hosts[alias]
	if !ok {
		return HostConfig{}, fmt.Errorf("host alias %q not found in hosts.json (use list_hosts to see available aliases)", alias)
	}
	if hc.Port == 0 {
		hc.Port = 22
	}
	if hc.Password == "" && hc.PasswordEnv != "" {
		hc.Password = os.Getenv(hc.PasswordEnv)
	}
	if hc.Password == "" {
		return HostConfig{}, fmt.Errorf("no password configured for host %q (set 'password' or 'password_env' in hosts.json)", alias)
	}
	if hc.MySQL != nil {
		if hc.MySQL.Bin == "" {
			hc.MySQL.Bin = "mysql"
		}
		if hc.MySQL.DumpBin == "" {
			hc.MySQL.DumpBin = "mysqldump"
		}
		if hc.MySQL.Host == "" {
			hc.MySQL.Host = "127.0.0.1"
		}
		if hc.MySQL.Port == 0 {
			hc.MySQL.Port = 3306
		}
		if hc.MySQL.Password == "" && hc.MySQL.PasswordEnv != "" {
			hc.MySQL.Password = os.Getenv(hc.MySQL.PasswordEnv)
		}
	}
	if hc.ClickHouse != nil {
		if hc.ClickHouse.Bin == "" {
			hc.ClickHouse.Bin = "clickhouse-client"
		}
		if hc.ClickHouse.Host == "" {
			hc.ClickHouse.Host = "127.0.0.1"
		}
		if hc.ClickHouse.Port == 0 {
			hc.ClickHouse.Port = 9000
		}
		if hc.ClickHouse.MaxThreads <= 0 {
			hc.ClickHouse.MaxThreads = 2
		}
		if hc.ClickHouse.MaxMemoryUsage <= 0 {
			hc.ClickHouse.MaxMemoryUsage = 2000000000 // 2GB safety cap
		}
		if hc.ClickHouse.Password == "" && hc.ClickHouse.PasswordEnv != "" {
			hc.ClickHouse.Password = os.Getenv(hc.ClickHouse.PasswordEnv)
		}
	}
	normalizePG := func(pg *PGConfig, isOpenGauss bool) {
		if pg == nil {
			return
		}
		if pg.Bin == "" {
			if isOpenGauss {
				pg.Bin = "gsql"
			} else {
				pg.Bin = "psql"
			}
		}
		if pg.DumpBin == "" {
			if isOpenGauss {
				pg.DumpBin = "gs_dump"
			} else {
				pg.DumpBin = "pg_dump"
			}
		}
		if pg.Host == "" {
			pg.Host = "127.0.0.1"
		}
		if pg.Port == 0 {
			pg.Port = 5432
		}
		if pg.Database == "" {
			pg.Database = "postgres"
		}
		if pg.Password == "" && pg.PasswordEnv != "" {
			pg.Password = os.Getenv(pg.PasswordEnv)
		}
	}
	normalizePG(hc.OpenGauss, true)
	normalizePG(hc.Postgres, false)
	return hc, nil
}

func (c *Client) WriteAudit(entry AuditEntry) {
	entry.Timestamp = time.Now().Format(time.RFC3339)
	_ = os.MkdirAll(filepath.Dir(c.AuditPath), 0o700)
	f, err := os.OpenFile(c.AuditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if b, err := json.Marshal(entry); err == nil {
		_, _ = f.Write(append(b, '\n'))
	}
}

func (c *Client) dial(hc HostConfig) (*ssh.Client, string, error) {
	target := fmt.Sprintf("%s@%s:%d", hc.User, hc.Host, hc.Port)
	cfg := &ssh.ClientConfig{
		User: hc.User,
		Auth: []ssh.AuthMethod{
			ssh.Password(hc.Password),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = hc.Password
				}
				return answers, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	addr := net.JoinHostPort(hc.Host, fmt.Sprintf("%d", hc.Port))
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, target, fmt.Errorf("ssh connect to %s failed: %w", target, err)
	}
	return conn, target, nil
}

func (c *Client) Exec(ctx context.Context, alias, toolName, command string) (string, error) {
	return c.ExecWithStdin(ctx, alias, toolName, command, command, nil, DefaultTimeout)
}

// ExecWithStdin runs a command with optional stdin and redacted auditCommand string.
func (c *Client) ExecWithStdin(ctx context.Context, alias, toolName, command, auditCommand string, stdin io.Reader, timeout time.Duration) (string, error) {
	start := time.Now()
	hc, err := c.ResolveHost(alias)
	if err != nil {
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Tool: toolName, Command: auditCommand,
			Decision: "error", Error: err.Error(),
		})
		return "", err
	}

	conn, target, err := c.dial(hc)
	if err != nil {
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Target: target, Tool: toolName, Command: auditCommand,
			Decision: "connect_error", Error: err.Error(), Duration: time.Since(start).String(),
		})
		return "", err
	}
	defer conn.Close()

	sess, err := conn.NewSession()
	if err != nil {
		return "", fmt.Errorf("create ssh session failed: %w", err)
	}
	defer sess.Close()

	var stdout, stderr limitedBuffer
	stdout.max = MaxOutputBytes
	stderr.max = 16 * 1024
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if stdin != nil {
		sess.Stdin = stdin
	}

	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()

	var runErr error
	select {
	case runErr = <-done:
	case <-runCtx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		runErr = fmt.Errorf("command timed out after %s", timeout)
	}

	auditErr := ""
	if runErr != nil {
		auditErr = runErr.Error()
	}
	c.WriteAudit(AuditEntry{
		HostAlias: alias, Target: target, Tool: toolName, Command: auditCommand,
		Decision: "allowed", Error: auditErr, Duration: time.Since(start).String(),
		Bytes: int64(stdout.buf.Len()),
	})

	var out bytes.Buffer
	out.Write(stdout.buf.Bytes())
	if stdout.truncated {
		out.WriteString("\n... [stdout truncated at 64KB] ...")
	}
	if stderr.buf.Len() > 0 {
		out.WriteString("\n--- stderr ---\n")
		out.Write(stderr.buf.Bytes())
	}
	if runErr != nil {
		out.WriteString(fmt.Sprintf("\n[exit note: %v]", runErr))
	}
	return out.String(), nil
}

// ExecStreamToFile executes a read-only remote command and streams stdout directly
// into a local file under exports/, writing zero temporary files on the remote host.
func (c *Client) ExecStreamToFile(ctx context.Context, alias, toolName, command, auditCommand string, stdin io.Reader, relOutputPath string, maxBytes int64) (*StreamResult, error) {
	start := time.Now()
	hc, err := c.ResolveHost(alias)
	if err != nil {
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Tool: toolName, Command: auditCommand,
			Decision: "error", Error: err.Error(),
		})
		return nil, err
	}

	localPath := filepath.Join(c.ExportsDir, relOutputPath)
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		return nil, fmt.Errorf("failed to create local export dir: %w", err)
	}

	conn, target, err := c.dial(hc)
	if err != nil {
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Target: target, Tool: toolName, Command: auditCommand,
			Decision: "connect_error", Error: err.Error(), Duration: time.Since(start).String(),
		})
		return nil, err
	}
	defer conn.Close()

	sess, err := conn.NewSession()
	if err != nil {
		return nil, fmt.Errorf("create ssh session failed: %w", err)
	}
	defer sess.Close()

	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe failed: %w", err)
	}
	var stderr limitedBuffer
	stderr.max = 32 * 1024
	sess.Stderr = &stderr
	if stdin != nil {
		sess.Stdin = stdin
	}

	// Write to temporary local file first, rename on clean completion
	tmpPath := localPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("failed to create local file %s: %w", tmpPath, err)
	}

	if err := sess.Start(command); err != nil {
		f.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to start remote command: %w", err)
	}

	if maxBytes <= 0 {
		maxBytes = MaxExportBytes
	}
	runCtx, cancel := context.WithTimeout(ctx, ExportTimeout)
	defer cancel()

	hasher := sha256.New()
	writer := io.MultiWriter(f, hasher)

	type copyResult struct {
		n   int64
		err error
	}
	copyCh := make(chan copyResult, 1)
	go func() {
		limited := io.LimitReader(stdoutPipe, maxBytes+1)
		n, copyErr := io.Copy(writer, limited)
		if n > maxBytes {
			copyErr = fmt.Errorf("export exceeded safety size cap (%d bytes)", maxBytes)
		}
		copyCh <- copyResult{n: n, err: copyErr}
	}()

	var written int64
	var copyErr error
	select {
	case res := <-copyCh:
		written = res.n
		copyErr = res.err
	case <-runCtx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		copyErr = fmt.Errorf("export timed out after %s", ExportTimeout)
	}

	waitErr := sess.Wait()
	closeErr := f.Close()

	var finalErr error
	if copyErr != nil {
		finalErr = copyErr
	} else if waitErr != nil {
		finalErr = fmt.Errorf("remote command failed: %w (stderr: %s)", waitErr, stderr.buf.String())
	} else if closeErr != nil {
		finalErr = closeErr
	}

	if finalErr != nil {
		_ = os.Remove(tmpPath)
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Target: target, Tool: toolName, Command: auditCommand,
			Decision: "export_error", Error: finalErr.Error(), Duration: time.Since(start).String(),
			Bytes: written, LocalFile: localPath,
		})
		return nil, finalErr
	}

	if err := os.Rename(tmpPath, localPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to finalize local file: %w", err)
	}

	res := &StreamResult{
		LocalPath: localPath,
		Bytes:     written,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		Duration:  time.Since(start),
		Stderr:    stderr.buf.String(),
	}
	c.WriteAudit(AuditEntry{
		HostAlias: alias, Target: target, Tool: toolName, Command: auditCommand,
		Decision: "allowed", Duration: res.Duration.String(),
		Bytes: res.Bytes, LocalFile: res.LocalPath,
	})
	return res, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.max - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}
