# mobaxterm-mcp

> 中文 | [English](README.en.md)

让 AI 助手直接操作你在 MobaXterm 里保存的服务器会话——列会话、连 SSH、执行命令、传文件、跑批量巡检、开隧道。

一个 MCP 服务，配置一次，WorkBuddy、Claude Code、Cursor、Cline、Claude Desktop 等客户端都能用。

**纯本地运行**：无遥测、不上传任何数据到互联网。密码只在你的机器上解密和使用。

---

## 目录

- [它能做什么](#它能做什么)
- [功能总览](#功能总览)
- [三步开始（小白版）](#三步开始小白版)
- [第一步：安装 Node.js](#第一步安装-nodejs)
- [第二步：安装本服务](#第二步安装本服务)
- [第三步：配置你的 AI 客户端](#第三步配置你的-ai-客户端)
- [认证：让它自动连上服务器](#认证让它自动连上服务器)
- [MobaXterm.ini 在哪（各种安装方式）](#mobaxtermini-在哪各种安装方式)
- [macOS / Linux 用户（仅源码运行）](#macos--linux-用户仅源码运行)
- [所有工具](#所有工具)
- [命令安全策略](#命令安全策略白名单制--三级分级)
- [全部环境变量](#全部环境变量)
- [常见问题](#常见问题)
- [隐私与安全](#隐私与安全)

---

## 它能做什么

装好之后，你可以直接对 AI 说：

- "列出我的服务器会话"
- "连上生产服务器，看看磁盘空间"
- "把本地的 app.log 传到测试服务器的 /tmp 下"
- "在 XXX 服务器上执行 `systemctl status nginx`"
- "帮我在所有虚拟机上批量看下 uptime 和磁盘占用"
- "把跳板机后面的 10.0.0.5:3306 映射到本机 13306"

AI 会通过本服务调用 MobaXterm 的会话，**复用你已经保存的密码**，无需每次手输。

---

## 功能总览

| 模块 | 能力 |
|---|---|
| **会话管理** | 自动发现本机 `MobaXterm.ini`（便携版/解压版、安装包版、Mac 拷贝版均可），解析全部 SSH 会话与分组；支持按分组、协议、名称、主机、用户名、端口多条件筛选；改了会话可热重载；主机与用户名默认脱敏 |
| **认证与凭据** | 自动检测是否需要 MobaXterm 主密码 → 本地校验 → 加密保存并自动解密会话密码；兼容 MobaXterm v25+、≤v24、旧版无主密码混淆、明文四种格式；凭据密钥可选三种存储后端（本机绑定 / 可迁移 / Windows DPAPI），支持加密备份导出与换机恢复；也支持私钥 / SSH agent / 独立密码三种传统认证 |
| **远程执行** | `ssh_exec` 执行远程命令，带超时中断、输出上限、按字节截断不乱码；长任务传 `background=true` 在远端 nohup 后台运行（不受超时限制），`ssh_task` 查状态 / 取输出 / 终止；`ssh_batch_exec` 多台并发执行并逐台汇总（巡检场景），一次授权覆盖全部目标 |
| **主机密钥校验** | TOFU 机制：首次连接自动记录服务器指纹到 `~/.mobaxterm-mcp/known_hosts`，之后指纹不一致（服务器重装 / 中间人）即拒绝连接；`MOBAXTERM_HOST_KEY_CHECK` 可切 `strict` / `off` |
| **SFTP 文件传输** | 上传/下载支持**单文件与目录递归**、**断点续传**（按已传字节追加，完整则跳过，`resume=false` 可关）；`ssh_list` 只读列远程目录；本地路径限制在允许目录内，可再按扩展名白名单过滤（`MOBAXTERM_LOCAL_EXTENSIONS`） |
| **连接复用** | 内置连接池（默认最多 4 条、空闲 5 分钟回收），同一会话重复调用免去重复握手；连接异常自动丢弃重建；`ssh_close` 手动关闭 |
| **SSH 隧道** | `ssh_forward` 同时支持本地转发（`-L`）、远程转发（`-R`）与 SOCKS5 动态转发（`-D`，本地 SOCKS5 服务端按请求目标出站）；可读取并使用 MobaXterm.ini `[PortForwarding]` 段保存的转发预设；支持 start / list / stop，仅允许回环监听，随进程退出自动关闭 |
| **命令安全分级** | 白名单制三级：只读查询直接放行；其余一切（含未知命令）需用户授权；危险命令永久拒绝。多行/heredoc/命令替换/shell 控制结构一律需授权 |
| **授权机制** | 改动操作先请求授权：客户端支持时弹 MCP 弹窗，否则直接弹**本机确认窗口**（Windows 为 Edge/Chrome `--app` 独立窗口，卡片式 HTML 界面并跟随系统浅色/深色模式自动切换，不用 PowerShell；macOS 为系统对话框 / Linux zenity），用户点同意才执行；也支持在对话中明确同意后由 AI 带 `userApproved=true` 重试；无法弹窗时返回「需要授权」不执行；危险命令永不执行 |
| **审计日志** | 每次执行、上传下载、授权、拒绝都写本地 JSONL（命令脱敏、不含密码与输出正文），`audit_tail` 可查；超过 5 MB 自动滚动为 `.1`，`action=prune` 可清理旧记录 |
| **隐私保护** | 零联网上传；主密码密文 + 独立密钥文件分离存储（AES-256-GCM + scrypt + 本机绑定）；明文只在内存；输出默认遮蔽 |
| **工程化** | Node.js 18+，Windows 原生支持（源码亦可在 macOS / Linux 运行）；57 项自动化测试覆盖解析、解密、安全分级、主机密钥校验、后台任务、连接池、断点续传、转发、凭据后端、备份、弹窗授权与 MCP 端到端；`npm run lint` 轻量检查；GitHub Actions CI 覆盖 Windows × Node 18/20/22；打 tag 自动构建 Windows x64 单文件可执行包并发布到 Releases |

---

## 三步开始（小白版）

| 步骤 | 做什么 | 预计 |
|---|---|---|
| 1 | 装 Node.js（已有可跳过） | 2 分钟 |
| 2 | 下载本项目 + 装依赖 | 2 分钟 |
| 3 | 把一段配置粘到你的 AI 客户端 | 1 分钟 |

配好后重启客户端，说一句"列出我的 SSH 会话"验证。

---

## 第一步：安装 Node.js

本服务需要 Node.js 18 或更高版本。

**检查是否已装**：打开终端（Windows 用 PowerShell / CMD，macOS 用终端），输入：

```bash
node -v
```

如果显示 `v18.x.x` 或更高（如 `v22.23.5`），跳过本节。如果提示"不是内部命令"，按下面装：

| 系统 | 做法 |
|---|---|
| Windows | 到 https://nodejs.org 下载 **LTS 版**安装包，双击一路下一步。装完重新打开终端 |

> 仅在源码方式运行于 macOS / Linux 时才需要对应系统的 Node（如 `brew install node`）；本项目只发布 Windows 可执行包。

装完再跑一次 `node -v` 确认。

---

## 第二步：安装本服务

### 方式 A：下载源码（推荐，适合所有人）

```bash
# 1. 克隆或下载本项目到本地，例如：
git clone https://github.com/slowpoke-bady/mobaxterm-mcp.git
cd mobaxterm-mcp

# 2. 安装依赖（只需一次）
npm install

# 3. 验证安装成功
npm test
```

看到 `pass 49` 之类的输出即成功。还可运行 `npm run lint` 做语法与禁用写法检查。

> 不会用 git？直接到 GitHub 页面点 "Code" → "Download ZIP"，解压后进入目录执行 `npm install`。

### 方式 B：全局安装 / npx（若已发布到 npm）

```bash
npm install -g mobaxterm-mcp
```

装完后服务的启动命令是 `mobaxterm-mcp`（下文配置里用它替代 `node <路径>/src/index.js`）。也可在客户端配置里用 `npx -y mobaxterm-mcp` 免安装运行。

### 方式 C：下载免安装可执行包（Releases，无需 Node.js）

到 [Releases](https://github.com/slowpoke-bady/mobaxterm-mcp/releases) 下载 Windows 压缩包，解压即用：

| 系统 | 下载文件 | 解压后 |
|---|---|---|
| Windows x64 | `mobaxterm-mcp-windows-x64.zip` | `mobaxterm-mcp-windows-x64.exe` |

客户端配置里把 `command` 指向该可执行文件的绝对路径，`args` 留空即可（需要自定义 ini 时仍可传 `--ini <路径>`）。

> 首次运行提示：Windows 可能弹出 SmartScreen，点「更多信息 → 仍要运行」。
> 校验完整性：对比 `SHA256SUMS.txt` 中的哈希。也可自行在 Windows 上构建：`npm run build:sea`（产物在 `dist/`，仅 windows-x64）。MobaXterm 只有 Windows 版，因此不构建 macOS / Linux 可执行包。

---

## 第三步：配置你的 AI 客户端

选你正在用的客户端，把对应 JSON 粘进去。**注意把路径换成你自己的实际路径**。

Windows 路径用正斜杠 `/` 或双反斜杠 `\\`，例如 `D:/Code/personal/mobaxterm-mcp/src/index.js`。

### WorkBuddy

配置文件：`C:\Users\<你的用户名>\.workbuddy\mcp.json`（macOS 为 `~/.workbuddy/mcp.json`）。没有就新建。

```json
{
  "mcpServers": {
    "mobaxterm": {
      "type": "stdio",
      "command": "D:/Software/Node/node.exe",
      "args": ["D:/Code/personal/mobaxterm-mcp/src/index.js"],
      "env": {}
    }
  }
}
```

改完后**重启 WorkBuddy**。

### Claude Code

方式一——命令行（最简单）：

```bash
claude mcp add mobaxterm -- node D:/Code/personal/mobaxterm-mcp/src/index.js
```

方式二——编辑配置文件。注意：如果设置了 `CLAUDE_CONFIG_DIR` 环境变量，要改的是那个目录下的 `.claude.json`，不是 `~/.claude.json`。

```json
{
  "mcpServers": {
    "mobaxterm": {
      "type": "stdio",
      "command": "D:/Software/Node/node.exe",
      "args": ["D:/Code/personal/mobaxterm-mcp/src/index.js"],
      "env": {}
    }
  }
}
```

验证：`claude mcp list`，应看到 `mobaxterm`。

### Cursor

配置：`~/.cursor/mcp.json`（项目级为项目目录 `.mcp.json`）：

```json
{
  "mcpServers": {
    "mobaxterm": {
      "command": "node",
      "args": ["D:/Code/personal/mobaxterm-mcp/src/index.js"]
    }
  }
}
```

### Cline（VS Code 插件）

Cline 设置里找到 "MCP Servers" → "Add Server"，填入：

- **Name**: `mobaxterm`
- **Command**: `node`
- **Args**: `D:/Code/personal/mobaxterm-mcp/src/index.js`

### Claude Desktop

配置文件位置：

| 系统 | 路径 |
|---|---|
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |

```json
{
  "mcpServers": {
    "mobaxterm": {
      "command": "node",
      "args": ["D:/Code/personal/mobaxterm-mcp/src/index.js"]
    }
  }
}
```

改完重启 Claude Desktop。

### CCSwitch 等 MCP 管理器

若用 CCSwitch 管理所有 agent 的 MCP，在其数据库 `mcp_servers` 表添加**一条**公共记录，配置同上，然后把 `enabled_*` 开关打开即可同步到所有 agent。只需配一次。

---

## 认证：让它自动连上服务器

### 推荐：复用 MobaXterm 已保存的密码（首次使用自动引导）

如果你在 MobaXterm 里连服务器时勾过"保存密码"，只需告诉本服务你的 **MobaXterm 主密码**，它就能在本地解密并自动连接，不用逐台服务器配置。

**首次使用只需两步，全部由工具引导完成：**

1. 在 AI 客户端里调用工具 **`credential_status`（检查凭证状态）**。
   - 它会自动读取 `MobaXterm.ini`，判断是否需要主密码、是否已配置，并返回下一步提示。
   - 示例返回：`需要主密码=true`、`加密条目数=35`、`主密码已配置=false`、`下一步=请调用「设置主密码」工具…`
2. 若提示需要主密码，调用工具 **`setup_master_password`（设置主密码）**，参数：
   ```json
   { "masterPassword": "你的MobaXterm主密码" }
   ```
   - 服务会先用真实 ini 条目**校验主密码是否正确**，校验通过后才写入。
   - 写入的是**密文**，不是明文密码；之后自动解密出会话密码并立即生效（无需重启当前客户端，其他客户端重启后生效）。

**写入后磁盘上有什么？**

| 文件 | 内容 |
|---|---|
| `~/.mobaxterm-mcp/credentials.json` | 仅密文：AES-256-GCM 的 `ciphertext` / `iv` / `tag` / `salt`，**没有任何明文密码** |
| `~/.mobaxterm-mcp/.vault.key` | 独立随机 256 位密钥（隐藏文件） |

**加密强度**：256 位随机密钥 + scrypt（N=131072, r=8, p=1）派生 + AES-256-GCM 认证加密 + 本机指纹绑定。密文与密钥**分开存放**，只拿到其中一个文件无法解密；换机器后需重新设置。明文只存在于内存，不写日志、不回传工具、**不上传互联网**。

**凭据存储后端（可选）**：通过环境变量 `MOBAXTERM_VAULT_BACKEND` 切换，写入时生效：

| 后端 | 密钥保护方式 | 适用场景 |
|---|---|---|
| `machine`（默认） | 密钥 + 本机指纹派生，换机/换用户失效 | 单机日常使用，安全性最高 |
| `portable` | 密钥不混入本机指纹，只依赖 `.vault.key` 文件 | 需要把 `~/.mobaxterm-mcp/` 目录整体拷到另一台机器使用（注意保护该目录） |
| `dpapi`（仅 Windows） | 密钥文件 `.vault.key.dpapi` 由 Windows DPAPI 按当前用户加密 | 不想手工管理密钥文件，绑定 Windows 登录用户；换用户/换机失效 |

**换机 / 重装：加密备份与恢复**（无需知道原密文，只需记得主密码对应的备份口令）：

```bash
# 旧机器：用备份口令加密导出当前主密码（口令至少 8 位，输入不回显）
npm run backup:export -- D:/backup/moba.cred.bak.json

# 新机器：先配置好 MobaXterm.ini，再恢复（自动校验能否解开本机 ini 后写入加密凭据）
npm run backup:import -- D:/backup/moba.cred.bak.json
```

备份文件是 `scrypt + AES-256-GCM` 密文（JSON），不含任何明文密码，可安全拷贝；口令错误或文件被篡改会直接拒绝。

**手动写入明文也会自动加密**：你可以直接编辑 `~/.mobaxterm-mcp/credentials.json`，写入：
```json
{ "masterPassword": "你的MobaXterm主密码" }
```
服务启动时会检测到这是明文，并**立刻用上面的加密方案重写该文件**（明文被移除，只剩密文），随后用该主密码解密会话密码。`credential_status` 会返回 `启动时发现明文并已加密=true`。若服务已在运行期间写入明文，调用一次 `credential_status` 也会立即检测并加密。

**命令行设置主密码（推荐，密码不回显）**：在项目目录执行

```bash
npm run setup
```

脚本会提示输入主密码（输入不回显、不进命令行历史），**先本地校验**能否解开 `MobaXterm.ini` 中的会话密码，校验失败直接退出不写盘；通过后才加密写入凭据文件。

**临时方式 — 环境变量（不落盘）**

在客户端配置的 `env` 里加：

```json
"env": { "MOBAXTERM_MASTER_PASSWORD": "你的MobaXterm主密码" }
```

环境变量优先级高于凭据文件，适合临时调试；明文会出现在客户端配置里，注意不要分享该配置。

### 其他认证方式（没用 MobaXterm 存密码时）

按优先级，可任选：

| 方式 | 在 `env` 里配置 |
|---|---|
| 私钥 | `"MOBAXTERM_SSH_KEY": "C:/Users/你/.ssh/id_ed25519"`（加密私钥再加 `MOBAXTERM_SSH_PASSPHRASE`） |
| SSH agent | `"SSH_AUTH_SOCK": "<agent 路径>"` |
| 密码 | `"MOBAXTERM_SSH_PASSWORD": "<密码>"` |

> 连接失败时，服务会返回中文提示告诉你该检查什么。

### 支持的 MobaXterm 版本与加密格式

本服务按版本自动识别解密，无需手动指定版本。同一条 ini 内混存多种格式也能逐条解出：

| MobaXterm 版本 | 存储格式 | 是否需要主密码 | 本服务处理方式 |
|---|---|---|---|
| **v25 及以上**（含 25.x / 26.x） | `_@` 前缀 + 16 字符随机 IV + base64(AES-256-CFB8)，密钥 = SHA512(主密码) 前 32 字节 | 需要 | 行内 IV 解密，自动识别 `_@` |
| **≤ v24**（设置过主密码） | 整串 base64，固定 IV = AES-256-ECB(密钥, 16 个零字节) | 需要 | 用主密码试解；`credential_status` 会提示疑似旧版条目，可照常调用「设置主密码」 |
| **旧版 / 未设主密码** | 16 字节字符表替换混淆（会话密码按 `系统用户名+主机名` 与 `连接用户名+主机名` 派生，凭据按 `SessionP` 派生），非 AES | 不需要 | 自动识别并本地解密；密码含中文按 GBK 还原 |
| **明文存储** | 直接可读文本 | 不需要 | 直接使用 |

- Passwords 段（会话密码，含 `port:user@host` 键）与 Credentials 段（`name=user:密文`）均支持。
- 旧版混淆算法依赖生成 ini 时的「本机计算机名 + 登录用户名」，只在本机可还原（与 MobaXterm 本身限制一致）。
- 首次检测会把 `_@` 条目计为"需要主密码"，把旧版 base64 条目计为"疑似旧版主密码条目"；旧版混淆与明文条目无需主密码即可使用。

---

## MobaXterm.ini 在哪（各种安装方式）

服务会自动查找，找不到时用 `--ini <路径>` 或环境变量 `MOBAXTERM_INI_PATH` 手动指定。

| 安装方式 | 常见 ini 位置 |
|---|---|
| **便携版 / 解压版** | 解压目录根部，如 `D:\Software\MobaXterm中文版26.4专业版\MobaXterm.ini` |
| **安装包版（Windows）** | `C:\Users\<用户>\Documents\MobaXterm\MobaXterm.ini` 或 `%APPDATA%\Mobatek\MobaXterm\` |
| **自定义位置** | 用 `MOBAXTERM_INI_PATH` 指向任意路径 |

手动指定示例（客户端配置的 `env`）：

```json
"env": { "MOBAXTERM_INI_PATH": "D:/Software/MobaXterm中文版26.4专业版/MobaXterm.ini" }
```

找不到时开启搜索路径：

```json
"env": { "MOBAXTERM_SEARCH_PATHS": "D:/Software;E:/tools" }
```

---

## macOS / Linux 用户（仅源码运行）

MobaXterm 本身只有 Windows 版，本项目也因此**只发布 Windows 可执行包**；但服务源码是 Node.js 实现，如有需要在 Mac 上用源码运行（`node src/index.js`，自行安装 Node），功能可用：

| 场景 | 做法 |
|---|---|
| ini 从 Windows 拷到 Mac | 放到 `~/.config/Mobatek/MobaXterm/MobaXterm.ini` 或 `~/Documents/MobaXterm/MobaXterm.ini`，服务会自动找到 |
| ini 在共享盘 / 其他位置 | 用 `MOBAXTERM_INI_PATH` 指定绝对路径 |
| 根本不用 MobaXterm，只想连 SSH | 也能用：客户端配置里只需给出会话信息，或用私钥/agent 认证 |

Mac 上命令路径通常是 `/usr/local/bin/node` 或 `brew` 的路径，用 `which node` 查。配置示例：

```json
{
  "mcpServers": {
    "mobaxterm": {
      "command": "/usr/local/bin/node",
      "args": ["/Users/你的用户名/mobaxterm-mcp/src/index.js"],
      "env": { "MOBAXTERM_INI_PATH": "/Users/你的用户名/Documents/MobaXterm/MobaXterm.ini" }
    }
  }
}
```

---

## 所有工具

共 14 个工具，按用途分组：

### 凭据与会话

| 工具 | 用途 |
|---|---|
| `credential_status` | **首次使用先调用**：检查是否需要主密码、是否已配置、可解密条目数、支持的加密版本 |
| `setup_master_password` | **首次使用第二步**：传入主密码，校验后加密写入；`force=true` 可覆盖 |
| `list_sessions` | 列出会话，可按 `group` / `protocol` / `query` / `host` / `username` / `port` 筛选；默认紧凑文本（每行 `id \| 组/名 \| 协议:端口`，省 token），`format=json` 返回结构化；含非 ssh 会话时末尾标注「仅可查看」 |
| `get_session` | 按 id / 名称 / `分组/名称` 获取单个会话详情 |
| `reload_sessions` | 在 MobaXterm 里改了会话后重新加载 ini |

### SSH 执行

| 工具 | 用途 |
|---|---|
| `ssh_test` | 测试连通性与延迟，不返回敏感信息 |
| `ssh_exec` | 执行远程命令：只读白名单直接执行，其余需授权，危险命令拒绝；支持 `timeoutMs`（1–600 秒）/ `maxBytes`（1 KB–10 MB）；`background: true` 后台执行（nohup，不受超时限制，立即返回任务 id） |
| `ssh_batch_exec` | 多会话并发执行同一命令并逐台汇总（巡检）；`concurrency` 1–16 默认 4；一次授权覆盖全部目标；`sessions` 省略则对全部 SSH 会话执行 |
| `ssh_task` | 管理后台任务：`status` 查状态 / `output` 取输出 / `kill` 终止（需授权）/ `list` 列全部；任务保存在远端 `~/.mobaxterm-mcp-tasks/`，服务重启不影响 |

### 文件传输

| 工具 | 用途 |
|---|---|
| `ssh_upload` | SFTP 上传本地文件或目录（目录递归创建并上传）；属于写操作，需用户授权；默认断点续传（`resume=false` 关闭）；本地路径须在允许目录与扩展名白名单内 |
| `ssh_download` | SFTP 下载远程文件或目录（目录递归下载）到允许的本地目录；默认断点续传（`resume=false` 关闭） |
| `ssh_list` | 只读列出远程目录内容（名称/类型/大小/修改时间），默认 200 条、最多 5000 条 |

### 连接、隧道与审计

| 工具 | 用途 |
|---|---|
| `ssh_forward` | 端口转发：本地转发 `-L`（本机 `127.0.0.1:端口` → 经会话 → 远端 `host:port`）、远程转发 `-R`（远端监听 → 回本机目标）、动态转发 `-D`（`direction:"dynamic"`，本地 SOCKS5 服务端，无认证仅 CONNECT，按客户端请求目标经会话出站）；`action=start` 建立（需授权）、`list` 查看运行中隧道与 ini 预设、`stop` 停止（不传 `id` 停全部） |
| `ssh_close` | 关闭连接池中复用的 SSH 连接（不传 `session` 则全部关闭） |
| `audit_tail` | 查看本地审计日志（已执行 / 未授权-未执行 / 拒绝 / 执行失败），支持 `limit` 与 `decision` 过滤；`action:"prune"` 清理旧记录只保留最近 `keep` 条（默认 1000） |

**MobaXterm 转发预设**：`ssh_forward action=list` 会列出 `MobaXterm.ini` `[PortForwarding]` 段中保存的规则（如 `楼宇经济-nacos`），用 `{"action":"start","preset":"楼宇经济-nacos"}` 即可启动——自动匹配对应会话、端口；会话不在书签时也会按规则中的 SSH 目标直连。预设是本地转发时对应 `-L`。

**连接池说明**：同一会话的多次调用复用一条 SSH 连接，默认最多 4 条、空闲 5 分钟自动回收（`MOBAXTERM_POOL_SIZE` / `MOBAXTERM_POOL_IDLE_MS` 可调）；连接异常或执行失败会自动丢弃并在下次调用时重新握手；服务退出时统一关闭。

---

## 命令安全策略（白名单制 + 三级分级）

`ssh_exec` 与 `ssh_batch_exec` 的每条命令在执行前都会在本地做静态分级（`src/safety.js`），不依赖远程主机：

| 级别 | 范围 | 行为 |
|---|---|---|
| **放行（只读白名单）** | 显式白名单内的查看/诊断命令：`ls`、`cat`、`grep`、`find`（不带删除/执行参数）、`ps`、`top`、`df`、`du`、`uname`、`ip addr`、`ss`、`systemctl status`、`journalctl`、`docker ps/logs`、`kubectl get`、`git status/log/diff`、`curl`（GET）、`python3 --version` 等；会写文件的命令（`sort -o`、`uniq 输入 输出`、`tree -o`、`xxd 输入 输出`、`ifconfig 网卡 up`、`arp -d`、`swapon` 等）参数不在白名单则降级；以及它们安全的管道/`&&`/`||` 组合 | 直接执行，无需授权 |
| **需授权（其余一切）** | **不在白名单内的一律需授权**（含未知命令、`tar`、`unzip`、`rsync` 等）、多行输入/heredoc、命令替换 `$(...)`/反引号、进程替换、shell 控制结构（`if`/`for`/`while`/`eval`/`source`…）、未闭合引号、写重定向 `>`、后台 `&`；以及 `rm`（非系统路径）、`mkdir`、`cp`、`mv`、`chmod`、`sed -i`、服务启停、装包、容器创建/删除、解释器、`ssh`/`scp` 等 | 先向用户请求授权（见下），同意后才执行，否则不执行 |
| **拒绝（危险命令）** | `rm -rf /`、`rm -rf ~`、`rm --no-preserve-root`、`mkfs`/`wipefs`/`shred`、`dd of=/dev/…`、写块设备、关机/重启/`systemctl reboot|poweroff`、`curl|sh`/`wget|bash`、改 `/etc/passwd` 等账号文件、`chmod -R 777 /`、fork 炸弹、`kill -9 1` | **永不允许，任何授权都不执行** |

> 白名单策略是「默认拒绝」：新命令或带新参数的命令不会被误放行，只会触发一次授权。

**超时与输出限制**：`ssh_exec` 默认 30 秒超时（可用 `timeoutMs` 覆盖，范围 1000–600000 毫秒；也可用 `MOBAXTERM_SSH_TIMEOUT` 改默认），超时会先发 `KILL` 信号再断开通道；`stdout`/`stderr` 各自默认上限 32 KB（可用 `maxBytes` 覆盖，范围 1 KB–10 MB），按字节截断并标记 `truncated: true`（同时提示可加大 `maxBytes`），不会截出乱码。交互式命令（`top`、`vim`、`less`）不适用；需要 TTY 的命令（如 `top -b -n1`、脚本检测终端）可传 `pty: true` 申请伪终端（stderr 并入 stdout）。**超过 10 分钟的长任务**（编译、大数据处理）传 `background: true`：命令在远端以 `nohup` 运行并立即返回任务 id，用 `ssh_task` 查询进度与输出。工具返回统一为紧凑 JSON（无缩进），进一步减少 token 消耗。

**授权方式**：

1. **对话授权（最稳）**：改动操作默认返回 `需要授权=true, 已执行=false` 并列出命令与原因，不执行任何操作；只有你在对话中明确同意后，AI 才能带 `userApproved=true` 重试并执行。带 `userApproved=true` 的请求不再弹窗，直接执行并记入审计（来源 `userApproved`）。
2. **弹窗授权**：AI 未带 `userApproved` 且客户端声明支持 MCP elicitation 时，服务会发起 MCP 弹窗授权，勾选「授权执行」并 Accept 后才执行；拒绝或取消则不执行。弹窗带「用途」说明：远程命令翻译成中文（如 `systemctl restart nginx` → 重启 systemd 服务：nginx），上传文件显示文件大小、类型与内容节选，端口转发说明转发方向与监听地址。
3. **本机弹窗（兜底）**：客户端不弹窗时——不支持 elicitation、请求失败、或声明支持却在瞬间返回取消（说明客户端没有弹窗界面）——服务会在本机桌面弹出确认窗口。**Windows**：启动本地临时 HTTP 页面（仅监听 `127.0.0.1` 随机端口 + 一次性 token），用 Edge/Chrome 的 `--app` 独立窗口展示横向两栏卡片式授权页（不依赖 PowerShell，不干扰日常浏览器窗口，窗口按主屏工作区自动居中）；页面用 `prefers-color-scheme` **自动跟随系统浅色/深色模式**；展示会话、操作、用途说明、命令或脚本内容节选、路径与判定原因；必须勾选「我已核对以上内容」后「授权执行」按钮才可用，Esc 拒绝、Enter 授权，60 秒无操作自动拒绝并关闭窗口。找不到 Edge/Chrome 时退化为系统默认浏览器标签页；可用 `MOBAXTERM_BROWSER` 指定浏览器可执行文件路径。**macOS** 为 osascript 对话框（允许/拒绝），**Linux** 需安装 `zenity`（允许/拒绝）。
4. **关闭弹窗**：`MOBAXTERM_ELICIT=off` 关闭 MCP 弹窗，`MOBAXTERM_NATIVE_DIALOG=off` 关闭本机系统弹窗；两者都关闭后只走对话授权 `userApproved`。

**审计日志**：每次远程执行、上传/下载、授权或拒绝（含被策略直接拒绝的命令）都会追加写入本地 `~/.mobaxterm-mcp/audit.log`（JSONL，一行一条）。记录字段：时间、工具、会话（id/名称/遮蔽后的主机/端口）、命令（脱敏后，`-p密码`/`--password=` 等口令参数已替换为 `***`）、分级、原因、决策（已执行 / 未授权-未执行 / 拒绝 / 执行失败）、授权来源（只读白名单 / elicit弹窗 / 本地弹窗 / userApproved）、退出码、耗时。**不记录任何密码、密钥或输出正文**。用 `audit_tail` 工具或直接查看文件均可；路径可用 `MOBAXTERM_AUDIT_LOG` 覆盖，文件权限限制为仅当前用户可读写；超过 5 MB 自动滚动为 `.1`（旧备份被覆盖，最多保留一代）。

> 上传文件（`ssh_upload`）与建立隧道（`ssh_forward start`）同样属于改动操作，需走上述授权流程。只读查询的管道/串联命令逐段审查，任一段不是只读即降级为「需授权」。

---

## 全部环境变量

| 变量 | 含义 |
|---|---|
| `MOBAXTERM_MASTER_PASSWORD` | MobaXterm 主密码（本地解密已保存密码） |
| `MOBAXTERM_CREDENTIALS_FILE` | 凭据文件路径（默认 `~/.mobaxterm-mcp/credentials.json`） |
| `MOBAXTERM_AUDIT_LOG` | 审计日志路径（默认 `~/.mobaxterm-mcp/audit.log`，超过 5 MB 自动滚动为 `.1`） |
| `MOBAXTERM_HOST_KEY_CHECK` | 主机密钥校验：`tofu`（默认，首连记录指纹、之后不一致拒绝）/ `strict`（未记录一律拒绝）/ `off` |
| `MOBAXTERM_KNOWN_HOSTS` | 指纹文件路径（默认 `~/.mobaxterm-mcp/known_hosts`） |
| `MOBAXTERM_INI_PATH` | 显式指定 `MobaXterm.ini` 路径 |
| `MOBAXTERM_SEARCH_PATHS` | 额外搜索路径（`;` 或 `:` 分隔） |
| `MOBAXTERM_SSH_KEY` / `MOBAXTERM_SSH_PASSPHRASE` | 私钥认证 |
| `MOBAXTERM_SSH_PASSWORD` | 密码认证 |
| `SSH_AUTH_SOCK` | agent 认证 |
| `MOBAXTERM_SSH_TIMEOUT` | 超时毫秒数（默认 30000） |
| `MOBAXTERM_POOL_SIZE` | 连接池最大复用连接数（默认 4） |
| `MOBAXTERM_POOL_IDLE_MS` | 连接池空闲回收时间毫秒（默认 300000） |
| `MOBAXTERM_REVEAL_SENSITIVE` | `1` 开启明文输出（还需单次调用传 `reveal: true`） |
| `MOBAXTERM_LOCAL_ROOTS` | SFTP 允许的本地目录（`;` 或 `:` 分隔） |
| `MOBAXTERM_LOCAL_EXTENSIONS` | SFTP 允许的本地文件扩展名白名单（如 `.log,.txt,.json`；不设则不限制） |
| `MOBAXTERM_VAULT_BACKEND` | 凭据密钥存储后端：`machine`（默认）/ `portable` / `dpapi`（仅 Windows） |
| `MOBAXTERM_ELICIT` | MCP 客户端弹窗开关：默认 `on`；`off` 关闭 |
| `MOBAXTERM_NATIVE_DIALOG` | 本机系统确认框开关：默认 `on`；`off` 关闭（无桌面环境自动跳过） |
| `MOBAXTERM_DIALOG_TIMEOUT_MS` | 本机弹窗等待超时毫秒（默认 60000，范围 5000–300000），超时视为不同意 |
| `MOBAXTERM_BROWSER` | Windows 授权弹窗使用的浏览器可执行文件路径（默认自动查找 Edge → Chrome → 系统默认浏览器） |

命令行参数：`--ini`、`--key`、`--passphrase`、`--password`、`--agent`、`--timeout`、`--help`。运行 `node src/index.js --help` 查看中文帮助。

---

## 常见问题

**Q：客户端里看不到 mobaxterm 工具？**
A：① 确认配置里的路径真实存在；② 配完必须重启客户端；③ Claude Code 用户检查 `CLAUDE_CONFIG_DIR` 是否指向了别的配置目录。

**Q：提示 `AUTH_FAILED` / 认证失败？**
A：① 确认 `~/.mobaxterm-mcp/credentials.json` 里主密码正确；② 确认该会话在 MobaXterm 里连过并保存了密码；③ 或改用私钥/agent/密码方式。

**Q：提示找不到 MobaXterm.ini？**
A：用 `MOBAXTERM_INI_PATH` 明确指定路径。参见[上面表格](#mobaxtermini-在哪各种安装方式)。

**Q：Mac 上能用吗？**
A：MobaXterm 只有 Windows 版，本项目也只提供 Windows 可执行包；Mac 上如需使用，只能用源码方式 `node src/index.js` 运行（自行安装 Node），把 ini 拷到 Mac 或指定路径即可，参见[macOS 章节](#macos--linux-用户仅源码运行)。

**Q：密码会上传吗？**
A：不会。所有解密在本地内存完成，不写日志、不回传、不打包。详见[隐私与安全](#隐私与安全)。

**Q：换了电脑或重装了系统，凭据还能用吗？**
A：默认 `machine` 后端绑定本机，直接拷文件会失效。用 `npm run backup:export` 在旧机器导出加密备份，新机器 `npm run backup:import` 恢复即可；或改用 `MOBAXTERM_VAULT_BACKEND=portable` 后重新设置主密码再整体拷贝凭据目录。

### 版本兼容与排障速查

| 现象 | 原因 | 处理 |
|---|---|---|
| `credential_status` 显示需要主密码但未配置 | ini 中存在 `_@` 或旧版 base64 加密条目 | 调用 `setup_master_password` 或 `npm run setup` |
| 主密码校验失败 | 密码输错（区分大小写）或 ini 中该条目不是用该主密码加密 | 在 MobaXterm 里确认能正常打开会话后重试 |
| 设置成功但连接某会话 `AUTH_FAILED` | 该会话在 MobaXterm 中未保存密码，或密码已变更 | 在 MobaXterm 中重新连接并保存密码；或改用私钥 / Agent |
| 提示"已尝试 N 种方式均被拒绝" | 私钥、Agent、会话密码都未通过 | 按提示检查 `~/.ssh` 私钥、`SSH_AUTH_SOCK` 或 `MOBAXTERM_SSH_PASSWORD` |
| 换机后 `credentials.json` 解不开 | 默认 `machine` 后端绑定本机指纹 | 用 `backup:import` 恢复，或改用 `portable` 后端 |
| `dpapi` 后端报错 | 非 Windows 平台 | 改用 `machine` 或 `portable` |
| 找不到 ini | 便携版/自定义路径未在默认搜索范围 | 设置 `MOBAXTERM_INI_PATH` 或 `MOBAXTERM_SEARCH_PATHS` |

---

## 隐私与安全

- **零上传**：无遥测、无外部网络请求；只有你显式触发的 SSH 会话才产生连接。
- **本地解密**：MobaXterm 保存的密码只用你提供的主密码在本机解密，不发送到任何地方。
- **内存驻留**：解密后的密码只在内存中，不写文件、不写日志、不通过工具回传。
- **加密落盘**：通过 `setup_master_password` 写入的主密码以 AES-256-GCM 密文保存；256 位随机密钥放在独立隐藏文件 `.vault.key`，两者分离，只拿到一个文件无法解密；密钥派生使用 scrypt 高成本算法并绑定本机。
- **凭据隔离**：主密码文件位于项目目录之外（`~/.mobaxterm-mcp/`），不会被 git 提交或打包进发布物。旧版明文写入会在启动时自动迁移为密文。
- **输出遮蔽**：工具默认遮蔽主机与用户名，需显式开启 `MOBAXTERM_REVEAL_SENSITIVE=1` 且单次传 `reveal: true` 才显示明文。
- **安全兜底**：命令白名单制默认拒绝未知操作；危险命令不可绕过；所有远程操作落审计日志便于追溯。

---

## 许可证

MIT
