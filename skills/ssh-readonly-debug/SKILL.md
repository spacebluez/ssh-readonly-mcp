---
name: ssh-readonly-debug
description: Standard operating procedure for strictly read-only Linux incident troubleshooting AND zero-remote-disk streaming data export (MariaDB/MySQL, ClickHouse, configs) on customer servers via the ssh-readonly-debug MCP server.
---

# Linux Read-Only Troubleshooting & Zero-Disk Export SOP

You are operating against a customer's production Linux server. **All remote actions MUST remain strictly read-only, with zero temporary files written on the remote machine.**

## Available Read-Only MCP Tools

### 1. Diagnostics
1. `list_hosts` — Discover configured server aliases and whether `mysql`/`clickhouse` configs exist (credentials are hidden).
2. `check_system(host)` — Collect a baseline health snapshot (uptime, memory, disk, top CPU/MEM processes, listening ports).
3. `inspect_service(host, service_name, log_lines)` — Inspect `systemctl status` and recent `journalctl` logs.
4. `read_file(host, path, tail_lines, grep_pattern)` — Read logs or config files with optional fixed-string filtering.
5. `exec_readonly(host, command)` — Fallback read-only commands validated by a strict Bash AST allowlist.

### 2. Zero-Remote-Disk Streaming Exports (saved locally under `exports/`)
6. `export_mysql_dump(host, database, tables?, no_create_info?, compress_gzip?, output_file)` — Non-locking MariaDB/MySQL dump (`--single-transaction --quick`) streamed directly to local disk.
7. `export_mysql_query(host, sql, raw_output?, output_file?)` — Engine-enforced `SET SESSION TRANSACTION READ ONLY` query.
8. `export_ch_query(host, sql, ch_fmt?, compress_gzip?, output_file?)` — Engine-enforced `--readonly=1 --max_threads=2 --max_memory_usage=2000000000` ClickHouse query/sample export via stdin (supports large `IN (...)` lists without remote temp files).
9. `export_pg_query(host, sql, database?, tuples_only?, output_file?)` — Engine-enforced `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY` query for openGauss (`gsql`) or PostgreSQL (`psql`).
10. `export_pg_dump(host, database, tables?, schema_only?, data_only?, compress_gzip?, output_file)` — Non-locking `gs_dump` / `pg_dump` streamed directly to local `exports/`.
11. `export_files_stream(host, remote_paths, output_file)` — Streams `tar -czf -` directly to local disk without creating remote archives.

## Workflow for Mock Data Export & Test Environment Staging

When exporting customer data for test/upgrade rehearsal:

1. **Never write temp files on the remote server**: Stream all dumps, ClickHouse samples, query results, and config archives directly to local `exports/<task>/` using the streaming tools above.
2. **Protect production DB & memory**:
   - Always check table/DB sizes first via `export_mysql_query` / `export_clickhouse_query` before pulling large datasets.
   - Never dump massive time-series tables in full; export targeted samples (e.g. energy twin IDs or short time windows) in `Native` format with `compress_gzip: true`.
3. **Perform SQL generation, secret redaction, SHA256, and final bundling locally**:
   - Generate large `IN (...)` SQL queries locally, redact passwords/tokens (`<REDACTED>`) in downloaded configs locally, compute `SHA256SUMS.txt` and build the final `.tar.gz` bundle on the local workstation.
4. **Conclude with a Manifest**: Report local output paths, sizes, SHA256 checksums, DB/sample stats, and explicitly confirm zero modifications or temp files were left on the customer host.
