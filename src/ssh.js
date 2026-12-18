import fs from 'node:fs';
import path from 'node:path';
import { Client } from 'ssh2';

export const AUTH_HINT = [
  '认证失败。请先调用「检查凭证状态」工具：若提示需要主密码且未配置，再调用「设置主密码」工具输入 MobaXterm 主密码（本地加密保存）。',
  '同时确认该会话已在 MobaXterm 中保存密码；也可改用 MOBAXTERM_SSH_KEY / SSH_AUTH_SOCK / MOBAXTERM_SSH_PASSWORD。',
].join('');
const isAuthError = (msg = '') => /auth|permission denied|all configured|keyboard-interactive|none/i.test(String(msg));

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
  if (auth.agentPath) {
    return { agent: auth.agentPath };
  }
  if (auth.password) {
    return { password: auth.password };
  }
  // 兜底：使用该会话从 MobaXterm 本地存储解密出的密码。
  if (session && config.sessionPasswords) {
    const pwd = config.sessionPasswords.get(session);
    if (pwd) return { password: pwd };
  }
  return null;
}

export function connect(session, config) {
  return new Promise((resolve, reject) => {
    const client = new Client();
    const auth = buildAuth(config, session);
    const timer = setTimeout(() => {
      client.end();
      reject(new Error(`SSH 连接超时（${config.timeoutMs} 毫秒）`));
    }, config.timeoutMs);

    client.once('error', (err) => {
      clearTimeout(timer);
      if (isAuthError(err.message)) {
        err.code = 'AUTH_FAILED';
        err.hint = AUTH_HINT;
      }
      reject(err);
    });
    client.once('ready', () => {
      clearTimeout(timer);
      resolve(client);
    });

    const connectOpts = {
      host: session.host,
      port: session.port,
      username: session.username || undefined,
      readyTimeout: config.timeoutMs,
      keepaliveInterval: 15000,
      ...(auth || {}),
    };
    client.connect(connectOpts);
  });
}

export function exec(client, command, config = {}) {
  const timeoutMs = Number(config.timeoutMs) > 0 ? Number(config.timeoutMs) : 30000;
  const max = Number(config.maxOutputBytes) > 0 ? Number(config.maxOutputBytes) : 262144;
  return new Promise((resolve, reject) => {
    client.exec(command, (err, stream) => {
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

export async function upload(client, session, localPath, remotePath, config) {
  const local = ensureLocalPath(localPath, config.localRoots);
  const sftp = await new Promise((resolve, reject) => {
    client.sftp((err, s) => (err ? reject(err) : resolve(s)));
  });
  await new Promise((resolve, reject) => {
    sftp.fastPut(local, remotePath, (err) => {
      sftp.end();
      err ? reject(err) : resolve();
    });
  });
  return { uploaded: true, bytes: fs.statSync(local).size };
}

export async function download(client, session, remotePath, localPath, config) {
  const local = ensureLocalPath(localPath, config.localRoots);
  fs.mkdirSync(path.dirname(local), { recursive: true });
  const sftp = await new Promise((resolve, reject) => {
    client.sftp((err, s) => (err ? reject(err) : resolve(s)));
  });
  await new Promise((resolve, reject) => {
    sftp.fastGet(remotePath, local, (err) => {
      sftp.end();
      err ? reject(err) : resolve();
    });
  });
  return { downloaded: true, bytes: fs.statSync(local).size };
}
