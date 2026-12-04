---
name: ssh-readonly-debug
description: Standard operating procedure for strictly read-only Linux incident troubleshooting on customer servers via the ssh-readonly-debug MCP server. Use whenever investigating remote Linux issues, service outages, high CPU/memory/disk, or application logs on customer machines.
---

# Linux Read-Only Troubleshooting SOP

You are investigating an issue on a customer's Linux server. **All remote actions MUST remain strictly read-only.**

## Available Read-Only MCP Tools

Always prefer the structured tools before falling back to `exec_readonly`:

1. `list_hosts` — Discover configured server aliases (credentials are hidden).
2. `check_system(host)` — Collect a baseline health snapshot (uptime, memory, disk, top CPU/MEM processes, listening ports).
3. `inspect_service(host, service_name, log_lines)` — Inspect `systemctl status` and recent `journalctl` logs for a unit.
4. `read_file(host, path, tail_lines, grep_pattern)` — Safely read logs or config files with optional fixed-string filtering.
5. `exec_readonly(host, command)` — Fallback for additional read-only diagnostics (`ps`, `ss`, `lsof`, `df`, `dmesg`, `docker ps/logs`, `nginx -t`, etc.). Commands are parsed with a Bash AST allowlist; mutations, redirections, and command substitutions will be blocked and logged.

## Investigation Workflow

Follow this layered funnel to pinpoint root causes quickly without flooding context:

1. **Identify Target**: Call `list_hosts` if the host alias is not yet confirmed.
2. **System Baseline**: Call `check_system(host)` to rule out obvious resource exhaustion (100% disk, OOM, runaway CPU, missing listening port).
3. **Service & Logs**:
   - Use `inspect_service(host, service_name)` for systemd services.
   - Use `read_file(host, path, tail_lines=100, grep_pattern="ERROR")` for application/nginx/database logs.
4. **Targeted Deep-Dive**: Use `exec_readonly(host, ...)` only for specific follow-ups (e.g., `dmesg -T | tail -n 50`, `ss -s`, `docker ps -a`, `docker logs --tail 100 <container>`).
   - Never use `tail -f`, `journalctl -f`, or interactive `top` (use `top -b -n 1`).
   - If a command is blocked by the AST policy, do NOT try to bypass it — rephrase using allowlisted read-only tools or ask the engineer.

## Final Report Format

Conclude every troubleshooting session with:

1. **现象与结论 (Root Cause Summary)**: Concise summary of what went wrong.
2. **关键证据 (Evidence)**: Exact log lines, metrics, or process/port outputs observed.
3. **建议修复方案 (Recommended Fix for Engineer)**: Concrete commands or config changes for the **human engineer** to review and execute manually (explicitly noting that no changes were made to the server).
