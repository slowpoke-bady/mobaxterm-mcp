import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { writeEncryptedCredential, readEncryptedCredential } from './vault.js';

export const CRED_FILE = path.join(os.homedir(), '.mobaxterm-mcp', 'credentials.json');
const ENV_MASTER = 'MOBAXTERM_MASTER_PASSWORD';
const ENV_CRED = 'MOBAXTERM_CREDENTIALS_FILE';
const PLACEHOLDER = '__PLEASE_FILL__';

// 读取 ini 文本；GBK 解码由调用方提供，失败回退 UTF-8。
function readIniText(iniPath, decode) {
  const buf = fs.readFileSync(iniPath);
  try {
    return decode ? decode(buf) : buf.toString('utf8');
  } catch {
    return buf.toString('utf8');
  }
}

// 读取旧版明文主密码（仅用于自动迁移，之后立即覆盖为密文）。
function readLegacyMaster(file) {
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    const v = typeof raw.masterPassword === 'string' ? raw.masterPassword.trim() : '';
    return v && v !== PLACEHOLDER ? v : null;
  } catch {
    return null;
  }
}

// 检测并迁移手动写入的明文主密码：发现 masterPassword 明文字段就立即改写为密文。
export function migrateLegacyCredential(file = process.env[ENV_CRED] || CRED_FILE) {
  const legacy = readLegacyMaster(file);
  if (!legacy) return { migrated: false, file };
  try {
    writeEncryptedCredential(file, legacy);
    return { migrated: true, file };
  } catch {
    return { migrated: false, file };
  }
}

// 加载主密码：环境变量（临时，不落盘）> 加密凭据文件。手动写入的明文会自动迁移为密文。
// 明文只存在于内存中，绝不写日志、不回传工具、不上传网络。
export function loadMasterPassword() {
  const file = process.env[ENV_CRED] || CRED_FILE;
  migrateLegacyCredential(file);
  const fromVault = readEncryptedCredential(file);
  const fromEnv = process.env[ENV_MASTER];
  return (fromEnv && fromEnv.trim()) || fromVault || null;
}

// 用 MobaXterm 主密码解密一条会话密码。
export function decryptOne(cipherB64, masterPassword) {
  const key = crypto.createHash('sha512').update(Buffer.from(masterPassword, 'utf8')).digest().subarray(0, 32);
  // IV = 用同一密钥对 16 个零字节做 AES-256-ECB 加密的结果（关闭填充）。
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null);
  ecb.setAutoPadding(false);
  const iv = Buffer.concat([ecb.update(Buffer.alloc(16)), ecb.final()]);
  const decipher = crypto.createDecipheriv('aes-256-cfb8', key, iv);
  const raw = Buffer.from(cipherB64, 'base64');
  return Buffer.concat([decipher.update(raw), decipher.final()]).toString('utf8');
}

// 首次使用检测：判断 ini 里的会话密码是否必须依靠主密码才能解密。
export function detectMasterPasswordRequired(iniPath, decode) {
  if (!fs.existsSync(iniPath)) {
    return { 需要主密码: false, 加密条目数: 0, 密码条目数: 0, 主密码标记: false, 依据: '未找到 MobaXterm.ini' };
  }
  const txt = readIniText(iniPath, decode);
  let sec = '';
  let encrypted = 0;
  let total = 0;
  let marked = false;
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (sec === 'Misc') {
      const eq = t.indexOf('=');
      if (eq >= 0 && /^(SessionPWD|MPSetDate|MPSetAccount|MPSetComputer)$/i.test(t.slice(0, eq).trim())) marked = true;
    }
    if (sec !== '密码' && sec !== 'Passwords') continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    total++;
    if (t.slice(eq + 1).trim().startsWith('_@')) encrypted++;
  }
  const need = encrypted > 0;
  let 依据 = '未发现以 _@ 开头的主密码加密条目，无需主密码';
  if (need && marked) 依据 = `发现 ${encrypted} 条主密码加密条目，且 ini 中存在主密码设置标记`;
  else if (need) 依据 = `发现 ${encrypted} 条以 _@ 开头的主密码加密条目`;
  return { 需要主密码: need, 加密条目数: encrypted, 密码条目数: total, 主密码标记: marked, 依据 };
}

// 用主密码试解一条真实记录，验证主密码是否正确（只判断可打印，不输出明文）。
export function verifyMasterPassword(iniPath, masterPassword, decode) {
  if (!masterPassword || !fs.existsSync(iniPath)) return false;
  const txt = readIniText(iniPath, decode);
  let sec = '';
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (sec !== '密码' && sec !== 'Passwords') continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const val = t.slice(eq + 1).trim();
    if (!val.startsWith('_@')) continue;
    try {
      const plain = decryptOne(val.slice(2), masterPassword);
      return plain.length > 0 && /^[\x20-\x7e]+$/.test(plain);
    } catch {
      return false;
    }
  }
  return false;
}

// 把主密码以密文写盘：密文 + 独立随机密钥文件，二者分离存放。
export function saveEncryptedMasterPassword(masterPassword) {
  const file = process.env[ENV_CRED] || CRED_FILE;
  return writeEncryptedCredential(file, masterPassword);
}

// 按 GBK/UTF-8 解码 ini，解析 [密码]（中文版）或 [Passwords]（英文版）段。
// 返回 Map，键统一为「user@host」「port:user@host」形式。
export function loadDecryptedPasswords(iniPath, masterPassword, decode) {
  if (!masterPassword || !fs.existsSync(iniPath)) return new Map();
  const txt = readIniText(iniPath, decode);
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
    const skeleton = {
      version: 2,
      scheme: 'aes-256-gcm+scrypt+machine-bound',
      note: '首次使用请通过 MCP 工具「设置主密码」写入；本文件仅保存密文。',
    };
    fs.writeFileSync(CRED_FILE, JSON.stringify(skeleton, null, 2) + '\n', { mode: 0o600 });
    return { created: true, file: CRED_FILE };
  }
  return { created: false, file: CRED_FILE };
}
