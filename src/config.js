import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ENV = {
  iniPath: 'MOBAXTERM_INI_PATH',
  searchPaths: 'MOBAXTERM_SEARCH_PATHS',
  sshKeyPath: 'MOBAXTERM_SSH_KEY',
  sshKeyPassphrase: 'MOBAXTERM_SSH_PASSPHRASE',
  sshAgent: 'SSH_AUTH_SOCK',
  sshPassword: 'MOBAXTERM_SSH_PASSWORD',
  timeout: 'MOBAXTERM_SSH_TIMEOUT',
  reveal: 'MOBAXTERM_REVEAL_SENSITIVE',
  localRoots: 'MOBAXTERM_LOCAL_ROOTS',
  localExtensions: 'MOBAXTERM_LOCAL_EXTENSIONS',
  auditLog: 'MOBAXTERM_AUDIT_LOG',
  hostKeyCheck: 'MOBAXTERM_HOST_KEY_CHECK',
};


function splitList(value) {
  if (!value) return [];
  return value.split(/[;,]/).map((s) => s.trim()).filter(Boolean);
}

export function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--ini' || a === '-i') out.iniPath = argv[++i];
    else if (a === '--key' || a === '-k') out.sshKeyPath = argv[++i];
    else if (a === '--passphrase') out.sshKeyPassphrase = argv[++i];
    else if (a === '--password') out.sshPassword = argv[++i];
    else if (a === '--agent') out.sshAgent = argv[++i];
    else if (a === '--timeout') out.timeout = Number(argv[++i]);
    else if (a === '--search-path') out.searchPaths = [...(out.searchPaths || []), argv[++i]];
    else if (a === '--help' || a === '-h') out.help = true;
  }
  return out;
}

export function loadConfig(argv = []) {
  const cli = parseCliArgs(argv);
  const config = {
    iniPath: cli.iniPath || process.env[ENV.iniPath] || null,
    searchPaths: [
      ...splitList(process.env[ENV.searchPaths]),
      ...(cli.searchPaths || []),
    ],
    auth: {
      privateKeyPath: cli.sshKeyPath || process.env[ENV.sshKeyPath] || null,
      passphrase: cli.sshKeyPassphrase || process.env[ENV.sshKeyPassphrase] || null,
      password: cli.sshPassword || process.env[ENV.sshPassword] || null,
      agentPath: cli.sshAgent || process.env[ENV.sshAgent] || null,
    },
    timeoutMs: Number.isFinite(cli.timeout)
      ? cli.timeout
      : Number(process.env[ENV.timeout]) || 30000,
    reveal: process.env[ENV.reveal] === '1' || process.env[ENV.reveal] === 'true',
    localRoots: splitList(process.env[ENV.localRoots]),
    localExtensions: splitList(process.env[ENV.localExtensions]).map((e) => (e.startsWith('.') ? e : `.${e}`).toLowerCase()),
    // 主机密钥校验模式：tofu（默认，首次记录指纹、之后不一致拒绝）/ strict（未记录一律拒绝）/ off（关闭）
    hostKeyCheck: /^(off|strict|tofu)$/i.test(String(process.env[ENV.hostKeyCheck] || '').trim())
      ? String(process.env[ENV.hostKeyCheck]).trim().toLowerCase()
      : 'tofu',
    // stdout/stderr 各自默认上限 32KB：兼顾常规输出与 token 消耗，可传 maxBytes 放大
    maxOutputBytes: 32768,
    help: Boolean(cli.help),
  };
  return config;
}

export const HELP_TEXT = `mobaxterm-mcp - MobaXterm 会话与 SSH MCP 服务（纯本地，无遥测）

用法：
  node src/index.js [选项]

选项：
  -i, --ini <路径>        MobaXterm.ini 路径（默认自动发现）
      --search-path <目录> 额外搜索目录（可重复）
  -k, --key <路径>        SSH 私钥文件
      --passphrase <字符串> 私钥口令
      --password <字符串>  SSH 密码（建议改用环境变量）
      --agent <路径>      SSH agent 套接字路径
      --timeout <毫秒>    SSH 连接/执行超时（默认 30000）
  -h, --help              显示本帮助

环境变量：
  ${ENV.iniPath}=<路径>
  ${ENV.searchPaths}=<目录1;目录2>
  ${ENV.sshKeyPath}=<路径>
  ${ENV.sshKeyPassphrase}=<字符串>
  ${ENV.sshPassword}=<字符串>
  ${ENV.sshAgent}=<路径>
  ${ENV.timeout}=<毫秒>
  MOBAXTERM_MASTER_PASSWORD=<字符串>   MobaXterm 主密码（用于本地解密已保存的会话密码）
  MOBAXTERM_CREDENTIALS_FILE=<路径>    凭据文件路径（默认 ~/.mobaxterm-mcp/credentials.json）
  MOBAXTERM_AUDIT_LOG=<路径>           审计日志路径（默认 ~/.mobaxterm-mcp/audit.log，超过 5MB 自动滚动为 .1）
  MOBAXTERM_HOST_KEY_CHECK=<tofu|strict|off> 主机密钥校验：tofu（默认，首次连接记录指纹，之后不一致拒绝）/ strict（未记录一律拒绝）/ off
  MOBAXTERM_POOL_SIZE=<数字>           连接池最大复用连接数（默认 4）
  MOBAXTERM_POOL_IDLE_MS=<毫秒>        连接池空闲回收时间（默认 300000）
  MOBAXTERM_LOCAL_EXTENSIONS=<扩展名列表>  允许通过 SFTP 上传/下载的本地文件扩展名（如 .log,.txt,.json；不设则不限制）
  MOBAXTERM_VAULT_BACKEND=<后端>       凭据密钥存储后端：machine（默认，本机绑定）/ portable（可迁移）/ dpapi（Windows 用户绑定）
  MOBAXTERM_ELICIT=<on|off>            是否启用授权弹窗（默认 on；off 时只用对话授权 userApproved）
  MOBAXTERM_NATIVE_DIALOG=<on|off>      是否启用本机系统确认框（默认 on；无桌面环境自动跳过）
  MOBAXTERM_DIALOG_TIMEOUT_MS=<毫秒>   本机弹窗等待超时（默认 60000），超时视为不同意

安全说明：
  - 所有数据仅留在本机；仅通过 stdio 与 MCP 客户端通信，不上传任何互联网。
  - MobaXterm 保存的密码仅用你提供的主密码在本地解密（来自环境变量或凭据文件）。
  - 解密后的密码只在内存中，绝不写日志、不写文件、不通过工具回传。
  - 命令安全采用白名单制：只读白名单直接执行，其余（含未知命令）需授权，危险命令永久拒绝。
  - 每次执行/授权/拒绝都会写入本地审计日志（命令已脱敏，不含密码）。
  - 凭据文件位于项目目录之外，不会被打包或提交。
`;

export function discoverIni(searchPaths = []) {
  const appendCandidate = (list, candidate) => {
    if (!candidate) return;
    const resolved = path.resolve(candidate);
    if (!list.includes(resolved)) list.push(resolved);
  };

  const candidates = [];
  if (process.platform === 'win32') {
    const appdata = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
    const localappdata = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    appendCandidate(candidates, path.join(appdata, 'Mobatek', 'MobaXterm', 'MobaXterm.ini'));
    appendCandidate(candidates, path.join(localappdata, 'Mobatek', 'MobaXterm', 'MobaXterm.ini'));
    appendCandidate(candidates, 'C:/Program Files/Mobatek/MobaXterm/MobaXterm.ini');
    appendCandidate(candidates, 'C:/Program Files (x86)/Mobatek/MobaXterm/MobaXterm.ini');
  } else {
    // macOS / Linux：MobaXterm 无原生版本，此处兼容把 Windows 的 ini 复制到常见位置的情况
    appendCandidate(candidates, path.join(os.homedir(), '.config', 'Mobatek', 'MobaXterm', 'MobaXterm.ini'));
    appendCandidate(candidates, path.join(os.homedir(), 'MobaXterm', 'MobaXterm.ini'));
    appendCandidate(candidates, path.join(os.homedir(), 'Documents', 'MobaXterm', 'MobaXterm.ini'));
    appendCandidate(candidates, path.join('/Applications', 'MobaXterm.app', 'Contents', 'Resources', 'MobaXterm.ini'));
  }

  for (const p of searchPaths) {
    appendCandidate(candidates, p);
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) {
      appendCandidate(candidates, path.join(p, 'MobaXterm.ini'));
    }
  }

  // 只浅层扫描常见根目录（深度 <= 3），不做全盘遍历。
  const roots = [
    os.homedir(),
    ...splitList(process.env.Path || process.env.PATH).map((p) => p.trim().replace(/^"|"$/g, '')),
    ...searchPaths,
  ];
  if (process.platform === 'win32') {
    for (const drive of ['C:', 'D:', 'E:', 'F:', 'G:']) roots.push(`${drive}\\`);
  }
  const seenRoots = new Set();
  for (const root of roots) {
    if (!root || seenRoots.has(root)) continue;
    seenRoots.add(root);
    try {
      if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) continue;
      for (const name of fs.readdirSync(root)) {
        const child = path.join(root, name);
        if (/moba/i.test(name)) {
          appendCandidate(candidates, child);
          try {
            if (fs.statSync(child).isDirectory()) appendCandidate(candidates, path.join(child, 'MobaXterm.ini'));
          } catch { /* ignore */ }
          continue;
        }
        // 再下探一层，兼容 D:/Software/<MobaXterm 目录>/ 这类便携版安装。
        try {
          if (!fs.statSync(child).isDirectory()) continue;
          for (const sub of fs.readdirSync(child)) {
            if (!/moba/i.test(sub)) continue;
            const grandchild = path.join(child, sub);
            appendCandidate(candidates, grandchild);
            try {
              if (fs.statSync(grandchild).isDirectory()) appendCandidate(candidates, path.join(grandchild, 'MobaXterm.ini'));
            } catch { /* ignore */ }
          }
        } catch { /* ignore unreadable dirs */ }
      }
    } catch { /* ignore unreadable roots */ }
  }

  for (const candidate of candidates) {
    try {
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch { /* ignore */ }
  }
  return null;
}
