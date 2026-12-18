import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

export const CRED_FILE = path.join(os.homedir(), '.mobaxterm-mcp', 'credentials.json');
const ENV_MASTER = 'MOBAXTERM_MASTER_PASSWORD';
const ENV_CRED = 'MOBAXTERM_CREDENTIALS_FILE';

// 加载主密码：环境变量（最高优先级）> 凭据文件。绝不写入日志。
export function loadMasterPassword() {
  if (process.env[ENV_MASTER]) return process.env[ENV_MASTER].trim();
  const file = process.env[ENV_CRED] || CRED_FILE;
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    return raw.masterPassword ? String(raw.masterPassword).trim() : null;
  } catch {
    return null;
  }
}

function decryptOne(cipherB64, masterPassword) {
  const key = crypto.createHash('sha512').update(Buffer.from(masterPassword, 'utf8')).digest().subarray(0, 32);
  // IV = 用同一密钥对 16 个零字节做 AES-256-ECB 加密的结果。
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null);
  ecb.setAutoPadding(false);
  const iv = Buffer.concat([ecb.update(Buffer.alloc(16)), ecb.final()]);
  const decipher = crypto.createDecipheriv('aes-256-cfb8', key, iv);
  const raw = Buffer.from(cipherB64, 'base64');
  return Buffer.concat([decipher.update(raw), decipher.final()]).toString('utf8');
}

// 按 GBK 解码 ini，解析 [密码]（中文版）或 [Passwords]（英文版）段。
// 返回 Map，键统一为「user@host」「port:user@host」形式。
export function loadDecryptedPasswords(iniPath, masterPassword, decode) {
  if (!masterPassword || !fs.existsSync(iniPath)) return new Map();
  const buf = fs.readFileSync(iniPath);
  let txt;
  try {
    // 解码器由调用方提供（iconv-lite）以处理 GBK；失败则回退 UTF-8
    txt = decode ? decode(buf) : buf.toString('utf8');
  } catch {
    txt = buf.toString('utf8');
  }
  const map = new Map();
  let sec = '';
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (sec !== '密码' && sec !== 'Passwords') continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const key = t.slice(0, eq).trim();
    const val = t.slice(eq + 1).trim();
    const b64 = val.startsWith('_@') ? val.slice(2) : val;
    let plain;
    try { plain = decryptOne(b64, masterPassword); } catch { continue; }
    if (!plain) continue;
    map.set(key.toLowerCase(), plain);
  }
  return map;
}

// 尝试常见键形式，为会话找到对应的解密密码。
export function passwordForSession(session, map) {
  if (!map || map.size === 0) return null;
  const host = (session.host || '').toLowerCase();
  const user = (session.username || '').toLowerCase();
  const port = String(session.port || '');
  const candidates = [
    `${user}@${host}`,
    `${port}:${user}@${host}`,
  ];
  for (const c of candidates) {
    if (map.has(c)) return map.get(c);
  }
  // 兜底：用「主机 + 用户名」的前后缀去匹配已存储的键。
  for (const [k, v] of map) {
    const at = k.lastIndexOf('@');
    if (at < 0) continue;
    const ku = k.slice(0, at).replace(/^[a-z]*\d*:/i, '');
    const kh = k.slice(at + 1);
    if (ku === user && (kh === host || kh.endsWith('.' + host) || host.endsWith('.' + kh))) return v;
  }
  return null;
}

export function ensureCredentialFile() {
  const dir = path.dirname(CRED_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(CRED_FILE)) {
    fs.writeFileSync(CRED_FILE, JSON.stringify({ masterPassword: '' }, null, 2) + '\n', { mode: 0o600 });
    return { created: true, file: CRED_FILE };
  }
  return { created: false, file: CRED_FILE };
}
