import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Client } from 'ssh2';
import { createHostVerifier } from './hostkeys.js';

export const AUTH_HINT = [
  '认证失败。请先调用「检查凭证状态」工具：若提示需要主密码且未配置，再调用「设置主密码」工具输入 MobaXterm 主密码（本地加密保存）。',
  '同时确认该会话已在 MobaXterm 中保存密码；也可改用 MOBAXTERM_SSH_KEY / SSH_AUTH_SOCK / MOBAXTERM_SSH_PASSWORD。',
].join('');
const isAuthError = (msg = '') => /auth|permission denied|all configured|keyboard-interactive|none/i.test(String(msg));
const WINDOWS_AGENT_PIPE = '\\\\.\\pipe\\openssh-ssh-agent';

// 兼容旧调用：返回显式配置或会话密码对应的单个认证对象
export function buildAuth(config, session) {
  const auth = config.auth || {};
  if (auth.privateKeyPath) {
    if (!fs.existsSync(auth.privateKeyPath)) {
      throw new Error(`SSH 私钥文件不存在：${auth.privateKeyPath}`);
    }
    return {
      privateKey: fs.readFileSync(auth.privateKeyPath),
      passphrase: auth.passphrase || undefined,
    };
  }
  if (auth.agentPath) return { agent: auth.agentPath };
  if (auth.password) return { password: auth.password };
  // 兜底：使用该会话从 MobaXterm 本地存储解密出的密码。
  if (session && config.sessionPasswords) {
    const pwd = config.sessionPasswords.get(session);
    if (pwd) return { password: pwd };
  }
  return null;
}

// 认证候选列表（按优先级）：显式配置 → MobaXterm 会话密码 → SSH Agent → ~/.ssh 常见私钥
// 前一种被拒绝时自动尝试下一种，并把尝试过的认证方式汇总到错误提示中。
export function authCandidates(config, session) {
  const list = [];
  const auth = config.auth || {};
  if (auth.privateKeyPath) {
    if (!fs.existsSync(auth.privateKeyPath)) {
      throw new Error(`SSH 私钥文件不存在：${auth.privateKeyPath}`);
    }
    list.push({
      label: `配置的私钥（${path.basename(auth.privateKeyPath)}）`,
      auth: { privateKey: fs.readFileSync(auth.privateKeyPath), passphrase: auth.passphrase || undefined },
    });
  }
  if (auth.agentPath) list.push({ label: '配置的 Agent', auth: { agent: auth.agentPath } });
  if (auth.password) list.push({ label: '配置的密码', auth: { password: auth.password } });

  const sessionPwd = session && config.sessionPasswords?.get?.(session);
  if (sessionPwd) list.push({ label: 'MobaXterm 保存的会话密码', auth: { password: sessionPwd } });

  const agent = process.env.SSH_AUTH_SOCK || (process.platform === 'win32' ? WINDOWS_AGENT_PIPE : null);
  if (!auth.agentPath && agent) {
    try {
      const usable = process.platform !== 'win32' || fs.existsSync(agent);
      if (usable) list.push({ label: 'SSH Agent', auth: { agent } });
    } catch { /* 忽略 */ }
  }
  for (const name of ['id_ed25519', 'id_ecdsa', 'id_rsa']) {
    const keyPath = path.join(os.homedir(), '.ssh', name);
    try {
      if (fs.statSync(keyPath).isFile()) {
        list.push({
          label: `本机私钥 ~/.ssh/${name}`,
          auth: { privateKey: fs.readFileSync(keyPath), passphrase: auth.passphrase || undefined },
        });
      }
    } catch { /* 忽略不存在的文件 */ }
  }
  return list;
}

// 连接会话：按候选认证方式依次尝试，任意一种成功即返回已就绪的 client
export function connect(session, config) {
  const candidates = authCandidates(config, session);
  if (!candidates.length) {
    const err = new Error('没有可用的 SSH 认证方式，请先在 MobaXterm 中保存密码或配置私钥 / Agent。');
    err.code = 'NO_AUTH';
    err.hint = AUTH_HINT;
    return Promise.reject(err);
  }
  const attempted = [];

  const attempt = (index) => {
    const { label, auth } = candidates[index];
    attempted.push(label);
    return new Promise((resolve, reject) => {
      const client = new Client();
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { client.end(); } catch { /* 忽略 */ }
        reject(new Error(`SSH 连接超时（${config.timeoutMs} 毫秒）`));
      }, config.timeoutMs);
      const cleanup = () => {
        clearTimeout(timer);
        client.removeListener('ready', onReady);
        client.removeListener('error', onError);
      };
      const onReady = () => {
        if (settled) return;
        settled = true;
        cleanup();
        if (attempted.length > 1) process.stderr.write(`SSH 连接成功，使用认证方式：${label}\n`);
        resolve(client);
      };
      const onError = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        try { client.end(); } catch { /* 忽略 */ }
        if (isAuthError(err.message) && index + 1 < candidates.length) {
          attempt(index + 1).then(resolve, reject);
          return;
        }
        if (isAuthError(err.message)) {
          const e = new Error(`SSH 认证失败：已尝试 ${attempted.length} 种方式（${attempted.join('、')}）均被拒绝。`);
          e.code = 'AUTH_FAILED';
          e.hint = `${AUTH_HINT} 本次已尝试：${attempted.join('、')}。`;
          reject(e);
          return;
        }
        // 主机密钥校验失败（TOFU 指纹不一致或 strict 模式未记录）：给出可操作的修复指引
        if (/Host denied|host key/i.test(err.message)) {
          const e = new Error(`主机密钥校验失败：${session.host}:${session.port} 的服务器指纹与已记录的不一致（可能是服务器重装或存在中间人风险），已拒绝连接。`);
          e.code = 'HOST_KEY_MISMATCH';
          e.hint = '若确认服务器本身变更（重装系统等），删除 ~/.mobaxterm-mcp/known_hosts 中该主机的记录后重试即可重新记录；若非你本人操作，请先排查网络环境。也可设 MOBAXTERM_HOST_KEY_CHECK=off 临时关闭校验。';
          reject(e);
          return;
        }
        reject(err);
      };
      client.once('ready', onReady);
      client.once('error', onError);
      try {
        const hostVerifier = createHostVerifier({
          host: session.host,
          port: session.port,
          mode: config.hostKeyCheck === 'off' ? 'off' : (config.hostKeyCheck || 'tofu'),
        });
        client.connect({
          host: session.host,
          port: session.port,
          username: session.username || undefined,
          readyTimeout: config.timeoutMs,
          keepaliveInterval: 15000,
          ...(hostVerifier ? { hostVerifier } : {}),
          ...auth,
        });
      } catch (syncErr) {
        onError(syncErr);
      }
    });
  };

  return attempt(0);
}

export function exec(client, command, config = {}) {
  const timeoutMs = Number(config.timeoutMs) > 0 ? Number(config.timeoutMs) : 30000;
  const max = Number(config.maxOutputBytes) > 0 ? Number(config.maxOutputBytes) : 32768;
  // pty=true 时申请伪终端（交互式/强制 TTY 的命令可用，如 top -b）；pty 模式 stderr 并入 stdout
  // 注意：ssh2 的 exec(cmd, opts, cb) 在 opts 为 undefined 时会因读取 opts.allowHalfOpen 抛错，必须传对象
  const execOptions = config.pty ? { pty: { term: 'xterm-256color' } } : {};
  return new Promise((resolve, reject) => {
    client.exec(command, execOptions, (err, stream) => {
      if (err) return reject(err);
      let stdout = '';
      let stderr = '';
      let truncated = false;
      let settled = false;
      const timer = setTimeout(() => {
        const timeoutErr = new Error(`SSH 命令执行超时（${timeoutMs} 毫秒），已中断。`);
        timeoutErr.code = 'EXEC_TIMEOUT';
        timeoutErr.hint = '可传 timeoutMs 调大超时（上限 600000 毫秒）；长任务建议后台执行，交互式命令（top/vim/less 等）不适用于本工具。';
        finish(timeoutErr);
        // 先尝试让远端进程收到 KILL，再关闭通道；部分实现不支持 signal，失败可忽略
        try { stream.signal('KILL'); } catch { /* 忽略 */ }
        try { stream.close(); } catch { /* 忽略 */ }
      }, timeoutMs);

      // 按字节上限截断，并避免把多字节字符截成乱码
      const append = (current, data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
        const remain = max - Buffer.byteLength(current, 'utf8');
        if (remain <= 0) { truncated = true; return current; }
        if (buf.length > remain) {
          truncated = true;
          const cut = buf.subarray(0, remain).toString('utf8').replace(/\uFFFD+$/, '');
          return current + cut;
        }
        return current + buf.toString('utf8');
      };
      stream.on('data', (data) => { stdout = append(stdout, data); });
      stream.stderr.on('data', (data) => { stderr = append(stderr, data); });
      stream.on('close', (code, signal) => finish(null, { exitCode: code, signal }));
      stream.on('error', (streamErr) => finish(streamErr));

      function finish(error, extra) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) return reject(error);
        resolve({ stdout, stderr, truncated, maxOutputBytes: max, timeoutMs, ...extra });
      }
    });
  });
}

function ensureLocalPath(localPath, roots) {
  const resolved = path.resolve(localPath);
  const allowed = (roots && roots.length ? roots : [process.cwd()]).map((r) => path.resolve(r));
  const ok = allowed.some((root) => resolved === root || resolved.startsWith(root + path.sep));
  if (!ok) {
    throw new Error(`本地路径超出允许目录范围：${path.basename(resolved)}`);
  }
  return resolved;
}

// 扩展名白名单校验（仅对文件生效；目录本身不校验，逐个文件校验）
function ensureLocalExtension(filePath, extensions) {
  if (!extensions || !extensions.length) return;
  const ext = path.extname(filePath).toLowerCase();
  if (!ext || !extensions.includes(ext)) {
    throw new Error(`本地文件扩展名不在允许列表内（允许：${extensions.join('、')}）：${path.basename(filePath)}`);
  }
}

export function validateLocalFile(localPath, config) {
  const resolved = ensureLocalPath(localPath, config.localRoots);
  let st = null;
  try { st = fs.statSync(resolved); } catch { /* 文件可能尚未创建（下载目标） */ }
  if (!st || st.isFile()) ensureLocalExtension(resolved, config.localExtensions);
  return resolved;
}

function sftpFor(client) {
  return new Promise((resolve, reject) => {
    client.sftp((err, s) => (err ? reject(err) : resolve(s)));
  });
}

const fastPutP = (sftp, local, remote) =>
  new Promise((resolve, reject) => sftp.fastPut(local, remote, (err) => (err ? reject(err) : resolve())));

const fastGetP = (sftp, remote, local) =>
  new Promise((resolve, reject) => sftp.fastGet(remote, local, (err) => (err ? reject(err) : resolve())));

const mkdirP = (sftp, dir) => new Promise((resolve) => sftp.mkdir(dir, () => resolve()));

const statP = (sftp, p) => new Promise((resolve, reject) => sftp.stat(p, (err, st) => (err ? reject(err) : resolve(st))));

const readdirP = (sftp, p) => new Promise((resolve, reject) => sftp.readdir(p, (err, list) => (err ? reject(err) : resolve(list))));

// 逐级创建远程目录（已存在会被忽略）
async function ensureRemoteDir(sftp, dir) {
  const abs = dir.startsWith('/');
  const parts = dir.split('/').filter(Boolean);
  let cur = abs ? '' : '.';
  for (const part of parts) {
    cur = `${cur}/${part}`;
    await mkdirP(sftp, cur);
  }
}

async function walkLocal(dir, base = dir) {
  const out = [];
  const items = await fs.promises.readdir(dir, { withFileTypes: true });
  for (const item of items) {
    const full = path.join(dir, item.name);
    const rel = path.relative(base, full).split(path.sep).join('/');
    if (item.isDirectory()) out.push(...await walkLocal(full, base));
    else if (item.isFile()) out.push({ local: full, rel, size: fs.statSync(full).size });
  }
  return out;
}

async function walkRemote(sftp, dir, base = dir, depth = 0) {
  if (depth > 16) throw new Error('远程目录层级过深，已中止（可能存在符号链接循环）');
  const out = [];
  const baseClean = base.replace(/\/+$/, '');
  for (const item of await readdirP(sftp, dir)) {
    if (item.filename === '.' || item.filename === '..') continue;
    const full = dir === '/' ? `/${item.filename}` : `${dir}/${item.filename}`;
    const rel = full.startsWith(`${baseClean}/`) ? full.slice(baseClean.length + 1) : item.filename;
    if (item.attrs.isDirectory()) out.push(...await walkRemote(sftp, full, base, depth + 1));
    else if (item.attrs.isFile()) out.push({ remote: full, rel, size: item.attrs.size || 0 });
  }
  return out;
}

// 单文件上传（支持断点续传：远端已有部分文件时从末尾追加）
async function putFile(sftp, local, remote, localSize, resume) {
  if (resume !== false) {
    const remoteSt = await statP(sftp, remote).catch(() => null);
    if (remoteSt && remoteSt.isFile()) {
      if (localSize > 0 && remoteSt.size === localSize) {
        return { bytes: 0, resumed: true, skipped: true, offset: localSize };
      }
      if (remoteSt.size > 0 && remoteSt.size < localSize) {
        await pipeline(
          fs.createReadStream(local, { start: remoteSt.size }),
          sftp.createWriteStream(remote, { flags: 'a' }),
        );
        return { bytes: localSize - remoteSt.size, resumed: true, skipped: false, offset: remoteSt.size };
      }
    }
  }
  await fastPutP(sftp, local, remote);
  return { bytes: localSize, resumed: false, skipped: false, offset: 0 };
}

// 单文件下载（支持断点续传：本地已有部分文件时从末尾追加）
async function getFile(sftp, remote, local, remoteSize, resume) {
  if (resume !== false) {
    let localSize = 0;
    try { localSize = fs.statSync(local).size; } catch { /* 本地尚无文件 */ }
    if (remoteSize > 0 && localSize === remoteSize) {
      return { bytes: 0, resumed: true, skipped: true, offset: localSize };
    }
    if (localSize > 0 && localSize < remoteSize) {
      await pipeline(
        sftp.createReadStream(remote, { start: localSize }),
        fs.createWriteStream(local, { flags: 'a' }),
      );
      return { bytes: remoteSize - localSize, resumed: true, skipped: false, offset: localSize };
    }
  }
  await fastGetP(sftp, remote, local);
  return { bytes: remoteSize, resumed: false, skipped: false, offset: 0 };
}

// 上传：本地是文件则单文件上传；是目录则递归创建远程目录并逐文件上传
export async function upload(client, session, localPath, remotePath, config) {
  const local = ensureLocalPath(localPath, config.localRoots);
  const st = fs.statSync(local);
  const resume = config.resume !== false;
  const sftp = await sftpFor(client);
  try {
    if (st.isDirectory()) {
      const files = await walkLocal(local);
      if (config.localExtensions && config.localExtensions.length) {
        const rejected = files.filter((f) => {
          const ext = path.extname(f.local).toLowerCase();
          return !ext || !config.localExtensions.includes(ext);
        });
        if (rejected.length) {
          throw new Error(`目录内有 ${rejected.length} 个文件扩展名不在允许列表内（允许：${config.localExtensions.join('、')}）：${rejected.slice(0, 5).map((f) => f.rel).join('、')}`);
        }
      }
      await ensureRemoteDir(sftp, remotePath);
      let bytes = 0;
      let resumed = 0;
      let skipped = 0;
      for (const f of files) {
        const target = `${remotePath.replace(/\/+$/, '')}/${f.rel}`;
        const sub = target.slice(0, target.lastIndexOf('/'));
        if (sub) await ensureRemoteDir(sftp, sub);
        const r = await putFile(sftp, f.local, target, f.size, resume);
        bytes += r.bytes;
        if (r.resumed) resumed += 1;
        if (r.skipped) skipped += 1;
      }
      return { uploaded: true, directory: true, files: files.length, bytes, resumedFiles: resumed, skippedFiles: skipped, resume };
    }
    ensureLocalExtension(local, config.localExtensions);
    const r = await putFile(sftp, local, remotePath, st.size, resume);
    return { uploaded: true, bytes: r.bytes, resumed: r.resumed, skipped: r.skipped, offset: r.offset, resume };
  } finally {
    try { sftp.end(); } catch { /* 忽略 */ }
  }
}

// 下载：远程是文件则单文件下载；远程是目录则递归下载到本地目录
export async function download(client, session, remotePath, localPath, config) {
  const local = ensureLocalPath(localPath, config.localRoots);
  const resume = config.resume !== false;
  const sftp = await sftpFor(client);
  try {
    const st = await statP(sftp, remotePath).catch(() => null);
    if (st && st.isDirectory()) {
      const files = await walkRemote(sftp, remotePath);
      if (config.localExtensions && config.localExtensions.length) {
        const rejected = files.filter((f) => {
          const ext = path.extname(f.remote).toLowerCase();
          return !ext || !config.localExtensions.includes(ext);
        });
        if (rejected.length) {
          throw new Error(`远程目录内有 ${rejected.length} 个文件扩展名不在允许列表内（允许：${config.localExtensions.join('、')}）：${rejected.slice(0, 5).map((f) => f.rel).join('、')}`);
        }
      }
      let bytes = 0;
      let resumed = 0;
      let skipped = 0;
      for (const f of files) {
        const target = path.join(local, ...f.rel.split('/'));
        ensureLocalExtension(target, config.localExtensions);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        const r = await getFile(sftp, f.remote, target, f.size, resume);
        bytes += r.bytes;
        if (r.resumed) resumed += 1;
        if (r.skipped) skipped += 1;
      }
      return { downloaded: true, directory: true, files: files.length, bytes, resumedFiles: resumed, skippedFiles: skipped, resume };
    }
    ensureLocalExtension(local, config.localExtensions);
    fs.mkdirSync(path.dirname(local), { recursive: true });
    const remoteSize = st ? st.size : 0;
    const r = await getFile(sftp, remotePath, local, remoteSize, resume);
    return { downloaded: true, bytes: r.bytes, resumed: r.resumed, skipped: r.skipped, offset: r.offset, resume };
  } finally {
    try { sftp.end(); } catch { /* 忽略 */ }
  }
}

// 列出远程目录（仅元数据，不读取文件内容）
export async function listRemote(client, remotePath, limit = 200) {
  const sftp = await sftpFor(client);
  try {
    const list = await readdirP(sftp, remotePath);
    const clean = list
      .filter((it) => it.filename !== '.' && it.filename !== '..')
      .map((it) => ({
        名称: it.filename,
        类型: it.attrs.isDirectory() ? '目录' : it.attrs.isFile() ? '文件' : '其他',
        字节: it.attrs.size ?? 0,
        修改时间: it.attrs.mtime ? new Date(it.attrs.mtime * 1000).toISOString() : '',
        长文件名: Boolean(it.attrs.isDirectory() && it.filename.length > 100),
      }))
      .sort((a, b) => (a.类型 === b.类型 ? a.名称.localeCompare(b.名称) : a.类型 === '目录' ? -1 : 1));
    const n = Math.max(1, Math.min(5000, Number(limit) || 200));
    return {
      路径: remotePath,
      条目数: clean.length,
      已截断: clean.length > n,
      条目: clean.slice(0, n),
    };
  } finally {
    try { sftp.end(); } catch { /* 忽略 */ }
  }
}
