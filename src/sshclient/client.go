package sshclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	MaxOutputBytes = 64 * 1024 // 64KB cap to protect agent context
	DefaultTimeout = 15 * time.Second
)

type HostConfig struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Password    string `json:"password,omitempty"`
	PasswordEnv string `json:"password_env,omitempty"`
	Description string `json:"description,omitempty"`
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
}

type Client struct {
	HostsPath string
	AuditPath string
}

func New(pluginRoot string) *Client {
	return &Client{
		HostsPath: filepath.Join(pluginRoot, "hosts.json"),
		AuditPath: filepath.Join(pluginRoot, "logs", "audit.jsonl"),
	}
}

func (c *Client) LoadHosts() (*HostsFile, error) {
	data, err := os.ReadFile(c.HostsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read hosts config at %s (copy hosts.example.json to hosts.json and fill in your servers): %w", c.HostsPath, err)
	}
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

func (c *Client) Exec(ctx context.Context, alias, toolName, command string) (string, error) {
	start := time.Now()
	hc, err := c.ResolveHost(alias)
	if err != nil {
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Tool: toolName, Command: command,
			Decision: "error", Error: err.Error(),
		})
		return "", err
	}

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
		Timeout:         10 * time.Second,
	}

	addr := net.JoinHostPort(hc.Host, fmt.Sprintf("%d", hc.Port))
	conn, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		c.WriteAudit(AuditEntry{
			HostAlias: alias, Target: target, Tool: toolName, Command: command,
			Decision: "connect_error", Error: err.Error(), Duration: time.Since(start).String(),
		})
		return "", fmt.Errorf("ssh connect to %s failed: %w", target, err)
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

	runCtx, cancel := context.WithTimeout(ctx, DefaultTimeout)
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
		runErr = fmt.Errorf("command timed out after %s", DefaultTimeout)
	}

	auditErr := ""
	if runErr != nil {
		auditErr = runErr.Error()
	}
	c.WriteAudit(AuditEntry{
		HostAlias: alias, Target: target, Tool: toolName, Command: command,
		Decision: "allowed", Error: auditErr, Duration: time.Since(start).String(),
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
