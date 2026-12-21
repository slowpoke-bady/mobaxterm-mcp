// 主机密钥校验（TOFU：Trust On First Use）
// 首次连接记录服务器公钥指纹到 ~/.mobaxterm-mcp/known_hosts（JSON，0600）；
// 之后每次连接比对指纹，不一致（中间人 / 服务器重装）则拒绝连接。
// 可用 MOBAXTERM_HOST_KEY_CHECK 控制：tofu（默认）/ strict（未记录一律拒绝）/ off（关闭校验，旧行为）。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

export function knownHostsPath(config = {}) {
  return config.knownHostsPath
    || process.env.MOBAXTERM_KNOWN_HOSTS
    || path.join(os.homedir(), '.mobaxterm-mcp', 'known_hosts');
}

// 与 OpenSSH known_hosts 一致的指纹格式：SHA256:Base64（去掉填充）
export function fingerprintPublicKey(pubKey) {
  const digest = crypto.createHash('sha256').update(pubKey).digest('base64').replace(/=+$/, '');
  return `SHA256:${digest}`;
}

function loadMap(file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveMap(file, map) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, `${JSON.stringify(map, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
}

// 生成 ssh2 的 hostVerifier 回调；mode=off 时返回 undefined（不启用校验）
export function createHostVerifier({ host, port, mode = 'tofu', file } = {}) {
  if (mode === 'off') return undefined;
  const store = file || knownHostsPath();
  const entryKey = `${host}:${port}`;
  return (hostPubKey, cb) => {
    try {
      const fp = fingerprintPublicKey(hostPubKey);
      const map = loadMap(store);
      const known = map[entryKey];
      if (!known) {
        if (mode === 'strict') {
          process.stderr.write(`主机 ${entryKey} 尚无已知指纹，strict 模式拒绝首连。可先用 tofu 模式记录指纹。\n`);
          return cb(false);
        }
        map[entryKey] = { fingerprint: fp, firstSeen: new Date().toISOString() };
        saveMap(store, map);
        process.stderr.write(`已记录主机 ${entryKey} 的 SSH 指纹（首次连接）：${fp}\n`);
        return cb(true);
      }
      if (known.fingerprint !== fp) {
        process.stderr.write(`主机 ${entryKey} 指纹变化！已知 ${known.fingerprint}，本次 ${fp}，拒绝连接。\n`);
        return cb(false);
      }
      cb(true);
    } catch (err) {
      process.stderr.write(`主机密钥校验异常（保守拒绝连接）：${err.message}\n`);
      cb(false);
    }
  };
}

// 用户确认服务器变更后，删除旧指纹以便重新记录（也可直接编辑 known_hosts 文件）
export function removeKnownHost({ host, port, file } = {}) {
  const store = file || knownHostsPath();
  const map = loadMap(store);
  const entryKey = `${host}:${port}`;
  if (!(entryKey in map)) return false;
  delete map[entryKey];
  saveMap(store, map);
  return true;
}

export function listKnownHosts(file) {
  const store = file || knownHostsPath();
  const map = loadMap(store);
  return Object.entries(map).map(([key, value]) => ({ 主机: key, 指纹: value.fingerprint, 首次记录: value.firstSeen }));
}
