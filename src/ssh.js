import fs from 'node:fs';
import path from 'node:path';
import { Client } from 'ssh2';

export const AUTH_HINT = [
  '认证失败。请确认已在 ~/.mobaxterm-mcp/credentials.json 配置正确的 MobaXterm 主密码',
  '（或 env MOBAXTERM_MASTER_PASSWORD），且该会话已在 MobaXterm 中保存密码；',
  '也可改用 MOBAXTERM_SSH_KEY / SSH_AUTH_SOCK / MOBAXTERM_SSH_PASSWORD。',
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

export function exec(client, command, config) {
  return new Promise((resolve, reject) => {
    client.exec(command, (err, stream) => {
      if (err) return reject(err);
      const max = config.maxOutputBytes || 262144;
      let stdout = '';
      let stderr = '';
      let truncated = false;
      let settled = false;
      const timer = setTimeout(() => {
        stream.close();
        finish(new Error(`SSH 命令执行超时（${config.timeoutMs} 毫秒）`));
      }, config.timeoutMs);

      const append = (current, data) => {
        const chunk = data.toString('utf8');
        const remain = max - current.length;
        if (remain <= 0) { truncated = true; return current; }
        if (chunk.length > remain) truncated = true;
        return current + chunk.slice(0, remain);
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
        resolve({ stdout, stderr, truncated, ...extra });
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
