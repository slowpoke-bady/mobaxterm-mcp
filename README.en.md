# mobaxterm-mcp

> [中文](README.md) | English

Let AI assistants operate the server sessions saved in your MobaXterm directly — list sessions, connect over SSH, run commands, transfer files, run batch checks, and open tunnels.

One MCP server, configured once, works with WorkBuddy, Claude Code, Cursor, Cline, Claude Desktop and any other MCP client.

**Fully local**: no telemetry, no data uploaded to the internet. Passwords are decrypted and used only on your machine.

---

## Table of Contents

- [What it can do](#what-it-can-do)
- [Feature Overview](#feature-overview)
- [Quick Start (3 steps)](#quick-start-3-steps)
- [Step 1: Install Node.js](#step-1-install-nodejs)
- [Step 2: Install this server](#step-2-install-this-server)
- [Step 3: Configure your AI client](#step-3-configure-your-ai-client)
- [Authentication: let it connect automatically](#authentication-let-it-connect-automatically)
- [Where is MobaXterm.ini (all install types)](#where-is-mobaxtermini-all-install-types)
- [macOS / Linux users (source only)](#macos--linux-users-source-only)
- [All Tools](#all-tools)
- [Command Safety Policy](#command-safety-policy-whitelist--three-levels)
- [Environment Variables](#environment-variables)
- [FAQ](#faq)
- [Privacy & Security](#privacy--security)

---

## What it can do

Once installed, just tell your AI:

- "List my server sessions"
- "Connect to the production server and check disk space"
- "Upload my local app.log to /tmp on the test server"
- "Run `systemctl status nginx` on server XXX"
- "Check uptime and disk usage across all my VMs in one batch"
- "Forward 10.0.0.5:3306 behind the bastion to local port 13306"

The AI reaches your MobaXterm sessions through this server, **reusing passwords you have already saved** — no need to type them again.

---

## Feature Overview

| Module | Capability |
|---|---|
| **Session management** | Auto-discovers local `MobaXterm.ini` (portable/ZIP, installer, or copied-on-Mac), parses all SSH sessions and groups; filters by group, protocol, name, host, username, port; hot reload after editing sessions; hosts and usernames masked by default |
| **Auth & credentials** | Detects whether the MobaXterm master password is needed → verifies locally → stores encrypted and decrypts session passwords automatically; supports MobaXterm v25+, ≤v24, legacy unobfuscated-password format, and plaintext; three key-storage backends (machine-bound / portable / Windows DPAPI) plus encrypted backup export and restore on a new machine; also supports private key / SSH agent / standalone password |
| **Remote execution** | `ssh_exec` runs remote commands with timeout, output cap and byte-safe truncation; long jobs pass `background=true` to run via nohup on the remote host (no timeout limit), managed with `ssh_task`; `ssh_batch_exec` runs concurrently across many hosts with per-host results (inspection scenario), one approval covers all targets |
| **Host key verification** | TOFU: the first connection records the server fingerprint into `~/.mobaxterm-mcp/known_hosts`; later mismatches (server reinstall / MITM) are rejected; switch with `MOBAXTERM_HOST_KEY_CHECK` (`strict` / `off`) |
| **SFTP transfer** | Upload/download support **single files and recursive directories**, plus **resumable transfer** (appends from the transferred offset, skips completed files, disable with `resume=false`); `ssh_list` lists remote directories read-only; local paths restricted to allowed roots with an optional extension whitelist (`MOBAXTERM_LOCAL_EXTENSIONS`) |
| **Connection reuse** | Built-in connection pool (max 4 connections, 5-minute idle eviction) avoids repeated handshakes; broken connections are dropped and re-established; `ssh_close` closes manually |
| **SSH tunnels** | `ssh_forward` supports local forwarding (`-L`), remote forwarding (`-R`) and SOCKS5 dynamic forwarding (`-D`, local SOCKS5 server routing by client request target); can list and start forwarding presets saved in `MobaXterm.ini` `[PortForwarding]`; start / list / stop; loopback bind only; closed on process exit |
| **Command safety levels** | Whitelist-based 3 levels: read-only queries run directly; everything else (including unknown commands) requires user approval; dangerous commands are permanently denied. Multiline/heredoc/command substitution/shell control structures always require approval |
| **Approval flow** | Mutating actions request approval: an MCP popup when the client supports it, otherwise a **native OS confirmation dialog** (Windows MessageBox / macOS dialog / Linux zenity); the action runs only after you approve. Chat approval via `userApproved=true` also works; without any confirmation it returns "approval required" and executes nothing. Dangerous commands are never executed |
| **Audit log** | Every execution, transfer, approval and denial is appended to local JSONL (redacted commands, no passwords or output bodies); query with `audit_tail`; auto-rotates at 5 MB to `.1`; `action=prune` keeps only the newest `keep` entries |
| **Privacy** | Zero network upload; encrypted master password + separate key file (AES-256-GCM + scrypt + machine binding); plaintext only in memory; masked output by default |
| **Engineering** | Node.js 18+, native on Windows (source also runs on macOS / Linux); 57 automated tests cover parsing, decryption, safety levels, host key verification, background tasks, pool, resumable transfer, forwarding, credential backends, backup, elicitation and MCP end-to-end; `npm run lint` lightweight checks; GitHub Actions CI on Windows × Node 18/20/22; pushing a tag auto-builds the Windows x64 standalone executable and publishes it to Releases |

---

## Quick Start (3 steps)

| Step | What | Time |
|---|---|---|
| 1 | Install Node.js (skip if present) | 2 min |
| 2 | Download this project + install deps | 2 min |
| 3 | Paste a config block into your AI client | 1 min |

After restarting the client, say "list my SSH sessions" to verify.

---

## Step 1: Install Node.js

Requires Node.js 18 or newer.

**Check**: open a terminal (PowerShell / CMD on Windows) and run:

```bash
node -v
```

If it prints `v18.x.x` or newer (e.g. `v22.23.5`), skip this. If not found, install:

| OS | How |
|---|---|
| Windows | Download the **LTS** installer from https://nodejs.org and click through. Reopen the terminal afterwards |

> Node for macOS / Linux is only needed when running from source there (e.g. `brew install node`); this project only ships Windows executables.

Verify again with `node -v`.

---

## Step 2: Install this server

### Option A: From source (recommended)

```bash
git clone https://github.com/slowpoke-bady/mobaxterm-mcp.git
cd mobaxterm-mcp

npm install
npm test
```

You should see `pass 49`. You can also run `npm run lint` for syntax and forbidden-pattern checks.

> No git? Use "Code" → "Download ZIP" on GitHub, extract, then run `npm install`.

### Option B: Global install / npx (if published to npm)

```bash
npm install -g mobaxterm-mcp
```

Then use `mobaxterm-mcp` as the launch command, or `npx -y mobaxterm-mcp` without installing.

### Option C: Prebuilt standalone executables (Releases, no Node.js required)

Download the Windows archive from [Releases](https://github.com/slowpoke-bady/mobaxterm-mcp/releases):

| OS | Download | Extracted binary |
|---|---|---|
| Windows x64 | `mobaxterm-mcp-windows-x64.zip` | `mobaxterm-mcp-windows-x64.exe` |

In your client config, set `command` to the absolute path of that binary and leave `args` empty (you can still pass `--ini <path>` when needed).

> First-run notes: on Windows SmartScreen may appear — choose "More info" → "Run anyway". Verify integrity with `SHA256SUMS.txt`. Or build locally on Windows with `npm run build:sea` (output in `dist/`, windows-x64 only). MobaXterm is Windows-only, so no macOS / Linux executables are built.

---

## Step 3: Configure your AI client

Pick your client and paste the JSON. **Replace paths with your own.** On Windows use forward slashes `/` or double backslashes `\\`, e.g. `D:/Code/personal/mobaxterm-mcp/src/index.js`.

### WorkBuddy

Config file: `C:\Users\<you>\.workbuddy\mcp.json` (macOS: `~/.workbuddy/mcp.json`). Create if missing.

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

Restart WorkBuddy afterwards.

### Claude Code

Option 1 — CLI:

```bash
claude mcp add mobaxterm -- node D:/Code/personal/mobaxterm-mcp/src/index.js
```

Option 2 — edit the config file. Note: if `CLAUDE_CONFIG_DIR` is set, edit `.claude.json` under that directory, not `~/.claude.json`.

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

Verify with `claude mcp list`.

### Cursor

`~/.cursor/mcp.json` (project-level: `.mcp.json` in the project):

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

### Cline (VS Code extension)

In Cline settings: "MCP Servers" → "Add Server":

- **Name**: `mobaxterm`
- **Command**: `node`
- **Args**: `D:/Code/personal/mobaxterm-mcp/src/index.js`

### Claude Desktop

| OS | Path |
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

Restart Claude Desktop afterwards.

### CCSwitch and other MCP managers

Add **one** shared record to the `mcp_servers` table with the config above and enable the `enabled_*` switches — it syncs to all agents. Configure once.

---

## Authentication: let it connect automatically

### Recommended: reuse passwords saved in MobaXterm

If you ticked "save password" in MobaXterm, just tell this server your **MobaXterm master password** and it decrypts and connects locally — no per-server setup.

**Two guided steps on first use:**

1. Call **`credential_status`**.
   - Reads `MobaXterm.ini`, checks whether a master password is required and whether it is configured, and returns the next step.
   - Example: `需要主密码=true`, `加密条目数=35`, `主密码已配置=false`, `下一步=请调用「设置主密码」工具…`
2. If required, call **`setup_master_password`**:
   ```json
   { "masterPassword": "your MobaXterm master password" }
   ```
   - The password is verified against real ini entries before anything is saved.
   - Only ciphertext is written; session passwords are decrypted immediately for the current client (other clients pick it up after restart).

**What is on disk?**

| File | Content |
|---|---|
| `~/.mobaxterm-mcp/credentials.json` | Ciphertext only: AES-256-GCM `ciphertext` / `iv` / `tag` / `salt` — **no plaintext password** |
| `~/.mobaxterm-mcp/.vault.key` | Independent random 256-bit key (hidden file) |

**Crypto**: random 256-bit key + scrypt (N=131072, r=8, p=1) + AES-256-GCM + machine fingerprint binding. Ciphertext and key are stored separately; one file alone cannot decrypt. Re-setup is required on a new machine. Plaintext exists only in memory — never logged, returned by tools, or uploaded.

**Key storage backends (optional)** — choose with `MOBAXTERM_VAULT_BACKEND` when writing credentials:

| Backend | Key protection | Use case |
|---|---|---|
| `machine` (default) | Key derived with machine fingerprint; invalid on another machine/user | Single-machine daily use, strongest binding |
| `portable` | Key not tied to machine fingerprint; depends only on the `.vault.key` file | Copying `~/.mobaxterm-mcp/` to another machine (protect that directory) |
| `dpapi` (Windows only) | `.vault.key.dpapi` wrapped by Windows DPAPI for the current user | No manual key file; bound to Windows login user; invalid for other users/machines |

**Moving to a new machine / reinstall: encrypted backup & restore**:

```bash
# Old machine: export the master password encrypted with a backup passphrase (min 8 chars, no echo)
npm run backup:export -- D:/backup/moba.cred.bak.json

# New machine: configure MobaXterm.ini first, then restore (verifies against local ini before writing)
npm run backup:import -- D:/backup/moba.cred.bak.json
```

The backup file is `scrypt + AES-256-GCM` ciphertext (JSON) with no plaintext password; wrong passphrase or tampering is rejected.

**Plaintext auto-migration**: if you manually write `{ "masterPassword": "..." }` into `~/.mobaxterm-mcp/credentials.json`, the server detects plaintext at startup and **immediately rewrites the file as ciphertext**, then uses it. `credential_status` reports `启动时发现明文并已加密=true`. If written while the server is running, calling `credential_status` triggers migration immediately.

**CLI setup (recommended, no echo)**:

```bash
npm run setup
```

Prompts for the master password without echo and outside shell history, verifies it against `MobaXterm.ini` locally (exits without writing on failure), then saves it encrypted.

**Temporary option — environment variable (not written to disk)**

```json
"env": { "MOBAXTERM_MASTER_PASSWORD": "your MobaXterm master password" }
```

Takes precedence over the credentials file; plaintext lives in client config, so do not share that config.

### Other auth methods (when MobaXterm has no saved password)

| Method | `env` entry |
|---|---|
| Private key | `"MOBAXTERM_SSH_KEY": "C:/Users/you/.ssh/id_ed25519"` (add `MOBAXTERM_SSH_PASSPHRASE` if encrypted) |
| SSH agent | `"SSH_AUTH_SOCK": "<agent path>"` |
| Password | `"MOBAXTERM_SSH_PASSWORD": "<password>"` |

> On failure the server returns a Chinese hint explaining what to check.

### Supported MobaXterm versions and formats

Detected automatically per entry; mixed formats in one ini are handled:

| MobaXterm | Format | Master password | Handling |
|---|---|---|---|
| **v25+** (25.x / 26.x) | `_@` prefix + 16-char random IV + base64(AES-256-CFB8), key = first 32 bytes of SHA512(master password) | Required | Inline IV decryption |
| **≤ v24** (with master password) | Plain base64, fixed IV = AES-256-ECB(key, 16 zero bytes) | Required | Tried with master password; `credential_status` flags legacy entries |
| **Legacy / no master password** | 16-byte character-table obfuscation (session password derived from `system user+hostname` and `connection user+hostname`; credentials from `SessionP`), not AES | Not required | Auto-decrypted locally; GBK for Chinese passwords |
| **Plaintext** | Readable text | Not required | Used directly |

- Both `Passwords` (`port:user@host` keys) and `Credentials` (`name=user:cipher`) sections are supported.
- Legacy obfuscation depends on the machine name and login user that created the ini, so it only decrypts on that machine (same limitation as MobaXterm itself).
- `_@` entries count as "master password required"; legacy base64 entries as "suspected legacy master-password entries"; legacy obfuscated and plaintext entries need no master password.

---

## Where is MobaXterm.ini (all install types)

Auto-discovered; override with `--ini <path>` or `MOBAXTERM_INI_PATH`.

| Install type | Common ini location |
|---|---|
| **Portable / ZIP** | Root of the extracted directory, e.g. `D:\Software\MobaXterm...\MobaXterm.ini` |
| **Installer (Windows)** | `C:\Users\<user>\Documents\MobaXterm\MobaXterm.ini` or `%APPDATA%\Mobatek\MobaXterm\` |
| **Custom** | Point `MOBAXTERM_INI_PATH` anywhere |

```json
"env": { "MOBAXTERM_INI_PATH": "D:/Software/MobaXterm/MobaXterm.ini" }
```

Extra search paths:

```json
"env": { "MOBAXTERM_SEARCH_PATHS": "D:/Software;E:/tools" }
```

---

## macOS / Linux users (source only)

MobaXterm itself is Windows-only, and this project therefore **only ships Windows executables**. The server source is Node.js, so you can still run it from source on a Mac (`node src/index.js`, install Node yourself):

| Scenario | How |
|---|---|
| Copy ini from Windows | Put it at `~/.config/Mobatek/MobaXterm/MobaXterm.ini` or `~/Documents/MobaXterm/MobaXterm.ini` |
| ini elsewhere | Set `MOBAXTERM_INI_PATH` |
| No MobaXterm at all | Use private key / agent auth with session info in the config |

Find node with `which node`.

```json
{
  "mcpServers": {
    "mobaxterm": {
      "command": "/usr/local/bin/node",
      "args": ["/Users/you/mobaxterm-mcp/src/index.js"],
      "env": { "MOBAXTERM_INI_PATH": "/Users/you/Documents/MobaXterm/MobaXterm.ini" }
    }
  }
}
```

---

## All Tools

14 tools in total:

### Credentials & sessions

| Tool | Purpose |
|---|---|
| `credential_status` | **Call first**: checks master-password requirement, configuration, decryptable count |
| `setup_master_password` | **Second step**: verifies and encrypts the master password; `force=true` to overwrite |
| `list_sessions` | Lists sessions; filter by `group` / `protocol` / `query` / `host` / `username` / `port`; compact text by default (one line per session: `id \| group/name \| proto:port`, token-saving), `format=json` for structured output |
| `get_session` | Get one session by id / name / `group/name` |
| `reload_sessions` | Reload ini after editing sessions in MobaXterm |

### SSH execution

| Tool | Purpose |
|---|---|
| `ssh_test` | Test connectivity and latency |
| `ssh_exec` | Run a remote command: read-only whitelist runs directly, others need approval, dangerous ones denied; supports `timeoutMs` (1–600 s) / `maxBytes` (1 KB–10 MB); `background: true` runs via nohup (no timeout limit, returns a task id immediately) |
| `ssh_batch_exec` | Run one command concurrently across sessions with per-host results; `concurrency` 1–16 (default 4); one approval covers all targets; omitting `sessions` targets all SSH sessions |
| `ssh_task` | Manage background tasks: `status` / `output` / `kill` (needs approval) / `list`; task files live in remote `~/.mobaxterm-mcp-tasks/` and survive server restarts |

### File transfer

| Tool | Purpose |
|---|---|
| `ssh_upload` | Upload local file or directory recursively via SFTP; requires approval; resumable by default (`resume=false` to disable); local path must be in allowed roots and pass the extension whitelist |
| `ssh_download` | Download remote file or directory recursively into allowed local roots; resumable by default (`resume=false` to disable) |
| `ssh_list` | List a remote directory read-only (name/type/size/mtime), default 200, max 5000 entries |

### Connections, tunnels & audit

| Tool | Purpose |
|---|---|
| `ssh_forward` | Port forwarding: local `-L` (`127.0.0.1:port` → session → remote `host:port`), remote `-R` (listen on remote → local target), dynamic `-D` (`direction:"dynamic"`, local SOCKS5 server, no auth / CONNECT only, outbound via the session per request); `start` (needs approval), `list` (active tunnels + ini presets), `stop` (all if `id` omitted) |
| `ssh_close` | Close pooled SSH connections (all if `session` omitted) |
| `audit_tail` | Read recent local audit entries; filter by `limit` and `decision`; `action:"prune"` trims the log to the newest `keep` entries (default 1000) |

**MobaXterm forwarding presets**: `ssh_forward action=list` also returns rules saved in `MobaXterm.ini` `[PortForwarding]`; start one with `{"action":"start","preset":"<name>"}` — matching session and ports are resolved automatically, and a direct SSH target is used if the rule is not in bookmarks.

**Connection pool**: sessions reuse one SSH connection across calls; default max 4, idle eviction after 5 minutes (`MOBAXTERM_POOL_SIZE` / `MOBAXTERM_POOL_IDLE_MS`); broken connections are discarded and re-handshaked; all closed on process exit.

---

## Command Safety Policy (whitelist + three levels)

Every `ssh_exec` / `ssh_batch_exec` command is statically classified locally (`src/safety.js`) before execution:

| Level | Scope | Behavior |
|---|---|---|
| **Allow (read-only whitelist)** | Explicitly listed inspection commands: `ls`, `cat`, `grep`, `find` (without delete/exec flags), `ps`, `top`, `df`, `du`, `uname`, `ip addr`, `ss`, `systemctl status`, `journalctl`, `docker ps/logs`, `kubectl get`, `git status/log/diff`, `curl` (GET), `python3 --version`, etc.; commands that can write files (`sort -o`, `uniq in out`, `tree -o`, `xxd in out`, `ifconfig iface up`, `arp -d`, `swapon`…) are downgraded when params are not safe; safe pipes / `&&` / `||` of the above | Executes directly |
| **Approval required (everything else)** | Anything not whitelisted (unknown commands, `tar`, `unzip`, `rsync`, …), multiline/heredoc, command substitution `$(...)` / backticks, process substitution, shell control structures (`if`/`for`/`while`/`eval`/`source`…), unclosed quotes, write redirection `>`, background `&`; plus `rm` (non-system path), `mkdir`, `cp`, `mv`, `chmod`, `sed -i`, service start/stop, package install, container create/remove, interpreters, `ssh`/`scp`, etc. | Requests user approval first; runs only if approved |
| **Deny (dangerous)** | `rm -rf /`, `rm -rf ~`, `rm --no-preserve-root`, `mkfs`/`wipefs`/`shred`, `dd of=/dev/…`, writing block devices, shutdown/reboot/`systemctl reboot|poweroff`, `curl|sh`/`wget|bash`, editing `/etc/passwd` etc., `chmod -R 777 /`, fork bombs, `kill -9 1` | **Never allowed, regardless of approval** |

> Default-deny: new commands or new flags never slip through; they just trigger one approval request.

**Timeout & output limits**: `ssh_exec` defaults to 30 s (`timeoutMs` 1000–600000, or `MOBAXTERM_SSH_TIMEOUT`); on timeout it sends `KILL` before closing the channel. `stdout`/`stderr` each capped at 32 KB by default (`maxBytes` 1 KB–10 MB), truncated on byte boundaries without garbled characters, flagged `truncated: true` (with a hint to raise `maxBytes`). Not suitable for interactive commands (`top`, `vim`, `less`); commands that require a TTY (e.g. `top -b -n1`) can pass `pty: true` to allocate a pseudo-terminal (stderr merges into stdout). **Long jobs over 10 minutes** (compilation, big-data processing): pass `background: true` — the command runs on the remote host via nohup and a task id is returned immediately; poll progress with `ssh_task`. Tool results are compact JSON (no indentation) to reduce token usage.

**Approval methods**:

1. **Chat approval (most reliable)**: mutating actions first return `需要授权=true, 已执行=false` with command and reason and execute nothing. Only after your explicit consent in chat may the AI retry with `userApproved=true`, which skips the popup, executes, and is audited as `userApproved`.
2. **Popup**: when the AI has not passed `userApproved` and the client declares MCP elicitation support, the server sends an MCP approval request; it runs only after you tick approve and Accept. Decline or cancel means no execution.
3. **Local dialog (fallback)**: when the client does not show a popup — no elicitation support, request failure, or an instant cancel (client has no popup UI) — the server shows a confirmation window on your desktop. **Windows**: a local one-shot HTTP page (loopback only, random port + token) rendered in a centered, two-column Edge/Chrome `--app` window titled `MobaXterm MCP 授权确认` (no PowerShell, no extra dependencies, follows the system light/dark theme automatically, custom taskbar icon); macOS uses an osascript dialog (Allow/Deny), Linux needs `zenity` (Allow/Deny). It shows the session, purpose, command or script excerpt and paths; you must tick the confirmation checkbox before Approve is enabled (Esc denies, Enter approves, 60 s timeout denies). It runs only if you approve; deny, close or timeout (default 60 s) means no execution.
4. **Disabling dialogs**: `MOBAXTERM_ELICIT=off` disables MCP popups; `MOBAXTERM_NATIVE_DIALOG=off` disables native dialogs. With both off, only chat approval (`userApproved`) is used.

**Audit log**: every remote execution, upload/download, approval or denial is appended to `~/.mobaxterm-mcp/audit.log` (JSONL). Fields: time, tool, session (id/name/masked host/port), command (redacted: `-p<password>` / `--password=` become `***`), level, reason, decision (executed / unapproved-not-executed / denied / failed), approval source (whitelist / elicitation / native dialog / userApproved), exit code, duration. **No passwords, keys or output bodies are logged.** Read via `audit_tail` or directly; override path with `MOBAXTERM_AUDIT_LOG`; file permissions owner-only.

> Upload (`ssh_upload`) and opening a tunnel (`ssh_forward start`) are also changes and follow the approval flow. Pipes/chains are inspected segment by segment; any non-read-only segment downgrades to "approval required".

---

## Environment Variables

| Variable | Meaning |
|---|---|
| `MOBAXTERM_MASTER_PASSWORD` | MobaXterm master password |
| `MOBAXTERM_CREDENTIALS_FILE` | Credentials file (default `~/.mobaxterm-mcp/credentials.json`) |
| `MOBAXTERM_AUDIT_LOG` | Audit log path (default `~/.mobaxterm-mcp/audit.log`, auto-rotates to `.1` beyond 5 MB) |
| `MOBAXTERM_HOST_KEY_CHECK` | Host key verification: `tofu` (default, record fingerprint on first connection, reject on mismatch) / `strict` (reject unrecorded hosts) / `off` |
| `MOBAXTERM_KNOWN_HOSTS` | Fingerprint store path (default `~/.mobaxterm-mcp/known_hosts`) |
| `MOBAXTERM_INI_PATH` | Explicit `MobaXterm.ini` path |
| `MOBAXTERM_SEARCH_PATHS` | Extra search paths (`;` or `:` separated) |
| `MOBAXTERM_SSH_KEY` / `MOBAXTERM_SSH_PASSPHRASE` | Private key auth |
| `MOBAXTERM_SSH_PASSWORD` | Password auth |
| `SSH_AUTH_SOCK` | Agent auth |
| `MOBAXTERM_SSH_TIMEOUT` | Timeout in ms (default 30000) |
| `MOBAXTERM_POOL_SIZE` | Max pooled connections (default 4) |
| `MOBAXTERM_POOL_IDLE_MS` | Pool idle eviction ms (default 300000) |
| `MOBAXTERM_REVEAL_SENSITIVE` | `1` enables unmasked output (still requires `reveal: true` per call) |
| `MOBAXTERM_LOCAL_ROOTS` | Allowed local roots for SFTP (`;` or `:` separated) |
| `MOBAXTERM_LOCAL_EXTENSIONS` | Allowed local file extensions for SFTP (e.g. `.log,.txt,.json`; no restriction when unset) |
| `MOBAXTERM_VAULT_BACKEND` | Credential key backend: `machine` (default) / `portable` / `dpapi` (Windows only) |
| `MOBAXTERM_ELICIT` | MCP client popup switch: default `on`; `off` disables |
| `MOBAXTERM_NATIVE_DIALOG` | Native OS dialog switch: default `on`; `off` disables (auto-skipped on headless systems) |
| `MOBAXTERM_DIALOG_TIMEOUT_MS` | Native dialog timeout ms (default 60000, range 5000–300000); timeout means deny |

CLI flags: `--ini`, `--key`, `--passphrase`, `--password`, `--agent`, `--timeout`, `--help`. Run `node src/index.js --help`.

---

## FAQ

**Q: Tools don't show up in the client?**
A: Check that paths exist; restart the client; Claude Code users check `CLAUDE_CONFIG_DIR`.

**Q: `AUTH_FAILED`?**
A: Verify the master password in `~/.mobaxterm-mcp/credentials.json`; make sure the session had its password saved in MobaXterm; or switch to key/agent/password auth.

**Q: MobaXterm.ini not found?**
A: Set `MOBAXTERM_INI_PATH`.

**Q: Does it work on Mac?**
A: MobaXterm is Windows-only and this project only ships Windows executables. On a Mac you can run it from source (`node src/index.js`, install Node yourself) — see the [macOS section](#macos--linux-users-source-only).

**Q: Are passwords uploaded?**
A: No. Everything is decrypted locally in memory.

**Q: Can I move credentials to a new machine or after a reinstall?**
A: The default `machine` backend is bound to this machine. Run `npm run backup:export` on the old machine and `npm run backup:import` on the new one; or re-set the master password with `MOBAXTERM_VAULT_BACKEND=portable` and copy the credential directory.

### Version compatibility & troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `credential_status` says master password required but not configured | ini has `_@` or legacy base64 encrypted entries | Call `setup_master_password` or run `npm run setup` |
| Master password verification fails | Wrong password (case-sensitive) or entries were encrypted with another password | Confirm the session opens in MobaXterm, then retry |
| Setup succeeds but one session gives `AUTH_FAILED` | No password saved for that session, or password changed | Reconnect in MobaXterm and save the password; or use a key / agent |
| "已尝试 N 种方式均被拒绝" | Key, agent and session password all rejected | Check `~/.ssh` keys, `SSH_AUTH_SOCK`, or `MOBAXTERM_SSH_PASSWORD` |
| Credentials unreadable after moving machines | Default `machine` backend is machine-bound | Restore with `backup:import` or use the `portable` backend |
| `dpapi` backend errors | Not on Windows | Use `machine` or `portable` |
| ini not found | Portable/custom path outside default search roots | Set `MOBAXTERM_INI_PATH` or `MOBAXTERM_SEARCH_PATHS` |

---

## Privacy & Security

- **Zero upload**: no telemetry, no external requests; connections occur only for sessions you explicitly use.
- **Local decryption**: saved passwords are decrypted only on your machine with your master password.
- **Memory only**: decrypted passwords never touch disk, logs or tool responses.
- **Encrypted at rest**: AES-256-GCM ciphertext with a separate 256-bit key in `.vault.key`; scrypt key derivation bound to the machine.
- **Isolated credentials**: stored outside the project (`~/.mobaxterm-mcp/`), never committed or packaged; plaintext auto-migrates to ciphertext.
- **Masked output**: hosts and usernames masked unless `MOBAXTERM_REVEAL_SENSITIVE=1` and `reveal: true`.
- **Safety net**: default-deny whitelist, unbypassable dangerous-command denylist, full audit trail.

---

## License

MIT
