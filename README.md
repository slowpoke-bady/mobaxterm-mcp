# mobaxterm-mcp

把 MobaXterm 会话与 SSH/SFTP 操作暴露给任意 MCP 客户端（WorkBuddy、Claude Code、Cursor 等）的 MCP 服务。

**纯本地设计**：无遥测、无外部网络请求；只有你显式选择的 SSH 会话才会产生连接。

## 安全设计

- **可选**：若提供 MobaXterm 主密码，服务会在**本地**解密会话密码（`[密码]` 段）并自动用于 SSH 认证；不提供则走下方通用凭证方式。
- 解密后的密码**仅在内存中**，不写日志、不写文件、不回传给工具、不上传网络。
- 主密码存放在项目目录之外的 `~/.mobaxterm-mcp/credentials.json`（不会被打包/提交），也可用环境变量注入。
- 工具输出默认遮蔽主机与用户名；仅当设置 `MOBAXTERM_REVEAL_SENSITIVE=1` 且单次调用传 `reveal: true` 时才显示明文。
- SFTP 本地路径限制在 `MOBAXTERM_LOCAL_ROOTS` 内（默认仅当前工作目录）。

## 安装

```bash
npm install
npm test
```

要求 Node.js >= 18。

## MCP 客户端配置

```json
{
  "mcpServers": {
    "mobaxterm": {
      "command": "node",
      "args": ["<绝对路径>/mobaxterm-mcp/src/index.js"],
      "env": {}
    }
  }
}
```

`MobaXterm.ini` 会自动在标准安装目录与便携版目录中查找。可用 `--ini <路径>` 或 `MOBAXTERM_INI_PATH` 指定。

## 认证方式（按优先级）

1. **复用 MobaXterm 已保存的密码（推荐）**：配置主密码后可零操作连接已保存密码的会话。二选一：
   - 凭据文件 `~/.mobaxterm-mcp/credentials.json`：`{ "masterPassword": "你的主密码" }`
   - 环境变量 `MOBAXTERM_MASTER_PASSWORD=<主密码>`（不落盘，适合临时/高安全场景）
2. 以下通用方式（若上面未配置或该会话无保存密码，按优先级使用）：

| 方式 | 配置 |
|---|---|
| 私钥 | `MOBAXTERM_SSH_KEY=<路径>`（可选 `MOBAXTERM_SSH_PASSPHRASE`） |
| SSH agent | `SSH_AUTH_SOCK=<agent 路径>` |
| 密码 | `MOBAXTERM_SSH_PASSWORD=<密码>`（建议用环境变量） |

命令行参数：`--ini`、`--key`、`--passphrase`、`--password`、`--agent`、`--timeout`、`--help`。

## 工具

| 工具 | 用途 |
|---|---|
| `list_sessions` | 列出会话，支持 `group` / `protocol` / `query` 过滤 |
| `get_session` | 按 id / 名称 / `分组/名称` 解析单个会话 |
| `ssh_test` | 测试连通性与延迟 |
| `ssh_exec` | 执行命令，输出默认遮蔽 |
| `ssh_upload` / `ssh_download` | SFTP 传输，限制在允许的本地目录内 |
| `reload_sessions` | MobaXterm 中修改会话后重新加载 |

## 环境变量

| 变量 | 含义 |
|---|---|
| `MOBAXTERM_INI_PATH` | 显式指定 `MobaXterm.ini` 路径 |
| `MOBAXTERM_SEARCH_PATHS` | 额外搜索路径（`;` 分隔） |
| `MOBAXTERM_SSH_KEY` / `MOBAXTERM_SSH_PASSPHRASE` | 私钥认证 |
| `MOBAXTERM_SSH_PASSWORD` | 密码认证 |
| `SSH_AUTH_SOCK` | agent 认证 |
| `MOBAXTERM_SSH_TIMEOUT` | 超时毫秒数（默认 30000） |
| `MOBAXTERM_REVEAL_SENSITIVE` | `1` 开启明文输出（还需单次调用传 `reveal: true`） |
| `MOBAXTERM_LOCAL_ROOTS` | SFTP 允许的本地目录（`;` 分隔） |

## 许可证

MIT
