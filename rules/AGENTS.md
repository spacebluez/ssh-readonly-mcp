# SSH Read-Only Troubleshooting Policy

When diagnosing remote Linux servers:

1. **Always use the `ssh-readonly-debug` MCP tools** (`list_hosts`, `check_system`, `inspect_service`, `read_file`, `exec_readonly`).
2. **Never invoke raw `ssh`, `scp`, `sftp`, `rsync`, or `sshpass` via `run_command`** — they are hard-blocked by the plugin's `PreToolUse` hook.
3. **Never attempt to read `hosts.json`** directly; passwords are isolated inside the MCP server process.
4. **Never attempt to mutate remote state** (no restarts, file edits, temp files, or cleanup commands). If remediation is required, output the exact recommended commands for the human engineer to review and execute manually.
