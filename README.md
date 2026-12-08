# ssh-readonly-mcp

> **Hard-enforced read-only SSH MCP Server & Antigravity Plugin for AI Agents**  
> 让 AI Agent 安全排查生产/客户现场 Linux 服务器——**只看不改，AST 级硬拦截，凭证隔离，全量审计**。

---

## 为什么需要它？

在派 AI Agent 通过 SSH 排查客户现场或生产 Linux 故障时，**仅靠 Prompt 约束“不要修改文件”并不可靠**。模型在排查受阻时仍可能顺手执行 `systemctl restart`、`sed -i`、`echo > file` 或写临时文件。

`ssh-readonly-mcp` 通过**四层硬边界**彻底解决这个问题：

1. **结构化只读排查 MCP 工具**：提供 `list_hosts`、`check_system`、`inspect_service`、`read_file` 四个参数化只读工具，覆盖 80% 排查场景，防路径穿越与命令注入。
2. **远程零落盘 · 本地流式只读导出（v1.1 新增）**：
   * `export_mysql_dump`：强制 `--single-transaction --quick`（不锁表）+ `gzip` 流式直写本地 `exports/`，不占客户机磁盘。
   * `export_mysql_query`：SQL 校验 + 引擎级 `SET SESSION TRANSACTION READ ONLY` 双重只读保护。
   * `export_ch_query`：SQL 校验 + 引擎级 `--readonly=1 --max_threads=2 --max_memory_usage=2000000000` 防写防 OOM，SQL 走 stdin 支持超长 `IN (...)` 抽样并 `Native + gzip` 流式落盘本地。
   * `export_pg_query` / `export_pg_dump`（v1.2 新增）：支持 **openGauss**（`gsql`/`gs_dump`，含 `ld_library_path`）与 **PostgreSQL**（`psql`/`pg_dump`），强制引擎级 `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`，支持按库查询与不锁表流式导出。
   * `export_files_stream`：通过 `tar -czf -` 流式拉取文件/配置到本地，不在客户机写任何临时包。
3. **Bash AST 语法级白名单（`exec_readonly`）**：基于 `mvdan.cc/sh/v3/syntax` 解析完整 Bash AST，而非脆弱的正则黑名单：
   * 只放行严格白名单内的只读命令（`cat`/`head`/`tail`/`grep`/`ps`/`ss`/`df`/`free`/`journalctl`/`systemctl status`/`docker ps|logs|inspect`/`nginx -t` 等）。
   * **硬拦截**所有重定向（仅允许 `2>/dev/null`、`2>&1`）、命令替换 `$(...)`/`` `...` ``、进程替换、变量赋值/展开、子 Shell/循环控制流、后台执行 `&`。
   * **硬拦截**高危命令及写参数（`rm`/`mv`/`cp`/`sed`/`awk`/`find`/`tee`/`xargs`/`python`/`bash`/`systemctl restart`/`docker exec|rm`/`nginx -s`/`dmesg -C`/`sysctl -w`/`tail -f` 等）。
3. **凭证隔离 + PreToolUse 防绕过钩子**：
   * 目标机密码保存在本地 `hosts.json`（或环境变量 `password_env`）中，仅由 MCP Server 进程读取，Agent 永远看不到密码。
   * 配套 `block-raw-ssh` PreToolUse Hook，硬拦截 Agent 在终端中直接调用裸 `ssh`/`scp`/`sftp`/`rsync`/`sshpass` 及读取 `hosts.json`。
4. **全量审计黑匣子**：每次远程调用（包括被拦截的尝试）均记录到 `logs/audit.jsonl`（时间、目标机、命令、放行/拦截、耗时、错误），便于事后追溯与自证。

---

## 目录结构

```text
ssh-readonly-mcp/
├── plugin.json                      # Antigravity 插件元数据
├── mcp_config.example.json          # MCP Server 配置模板
├── hooks.json                       # Antigravity PreToolUse 防绕过钩子配置
├── hosts.example.json               # 目标 Linux 服务器配置模板
├── rules/AGENTS.md                  # 只读排查全局规则
├── skills/ssh-readonly-debug/
│   └── SKILL.md                     # Linux 现场只读排查 SOP
└── src/                             # 纯 Go 源码（零外部运行时依赖）
    ├── go.mod
    ├── validator/                   # Bash AST 校验器 + 单元测试
    ├── sshclient/                   # SSH 密码认证客户端 + 超时/截断/审计
    └── cmd/
        ├── ssh-ro-mcp/              # MCP Stdio Server
        └── block-raw-ssh/           # PreToolUse Hook 拦截器
```

---

## 快速开始

### 1. 编译（需要 Go 1.21+）

**Windows (PowerShell):**
```powershell
cd src
go test -v ./...
go build -o ..\bin\ssh-ro-mcp.exe .\cmd\ssh-ro-mcp
go build -o ..\bin\block-raw-ssh.exe .\cmd\block-raw-ssh
```

**macOS / Linux:**
```bash
cd src
go test -v ./...
go build -o ../bin/ssh-ro-mcp ./cmd/ssh-ro-mcp
go build -o ../bin/block-raw-ssh ./cmd/block-raw-ssh
```

### 2. 配置目标机器

复制 `hosts.example.json` 为 `hosts.json` 并填入你的 Linux 服务器（支持明文 `password` 或环境变量 `password_env`）：

```json
{
  "hosts": {
    "customer-app-1": {
      "host": "192.168.1.100",
      "port": 22,
      "user": "ops",
      "password": "YOUR_PASSWORD",
      "description": "Customer App Server #1"
    }
  }
}
```

### 3. 在 Antigravity 中作为插件使用

1. 将本仓库放到 `~/.gemini/config/plugins/ssh-readonly-debug/`。
2. 复制 `mcp_config.example.json` 为 `mcp_config.json`，将路径替换为你本机的实际绝对路径。
3. 新开一个对话，直接让 Agent 排查即可：
   * “检查一下 `customer-app-1` 的系统负载、内存、磁盘和监听端口”
   * “排查 `customer-app-1` 上 `nginx` 服务状态和最近 100 行日志”

### 4. 在其他 MCP 客户端中使用（Claude Desktop / Cursor 等）

本项目的 `ssh-ro-mcp` 是标准 MCP Stdio Server，可直接接入任意支持 MCP 的客户端：

```json
{
  "mcpServers": {
    "ssh-readonly-debug": {
      "command": "/path/to/ssh-readonly-mcp/bin/ssh-ro-mcp",
      "args": [],
      "env": {
        "PLUGIN_ROOT": "/path/to/ssh-readonly-mcp"
      }
    }
  }
}
```

---

## 安全与定制

* **自定义白名单**：修改 `src/validator/validator.go` 中的 `allowedCommands` 和参数规则，然后执行 `go test ./...` 并重新编译。
* **查看审计日志**：所有操作均追加记录在 `logs/audit.jsonl` 中。
* **切勿提交敏感文件**：`hosts.json`、`logs/`、`mcp_config.json`、`bin/` 均已加入 `.gitignore`。

## License

MIT
