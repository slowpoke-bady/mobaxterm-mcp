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
    maxOutputBytes: 262144,
    help: Boolean(cli.help),
  };
  return config;
}

export const HELP_TEXT = `mobaxterm-mcp - MobaXterm session & SSH MCP server (local only, no telemetry)

Usage:
  node src/index.js [options]

Options:
  -i, --ini <path>        MobaXterm.ini path (default: auto-discover)
      --search-path <dir> Extra directory to search (repeatable)
  -k, --key <path>        SSH private key file
      --passphrase <str>  Private key passphrase
      --password <str>    SSH password (prefer env var)
      --agent <path>      SSH agent socket path
      --timeout <ms>      SSH connect/exec timeout (default 30000)
  -h, --help              Show this help

Environment variables:
  ${ENV.iniPath}=<path>
  ${ENV.searchPaths}=<dir1;dir2>
  ${ENV.sshKeyPath}=<path>
  ${ENV.sshKeyPassphrase}=<str>
  ${ENV.sshPassword}=<str>
  ${ENV.sshAgent}=<path>
  ${ENV.timeout}=<ms>

Security:
  - No data leaves the machine; stdio MCP only.
  - MobaXterm encrypted passwords are NEVER read or decrypted.
  - Credentials are passed via env/CLI/agent and never returned by tools.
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
    appendCandidate(candidates, path.join(os.homedir(), '.config', 'Mobatek', 'MobaXterm', 'MobaXterm.ini'));
  }

  for (const p of searchPaths) {
    appendCandidate(candidates, p);
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) {
      appendCandidate(candidates, path.join(p, 'MobaXterm.ini'));
    }
  }

  // Shallow scan of likely roots (depth <= 3), no full-disk traversal.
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
        // One extra level for portable installs under roots like D:/Software/<MobaXterm dir>/.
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
