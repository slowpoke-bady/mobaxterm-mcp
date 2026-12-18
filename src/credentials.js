import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import iconv from 'iconv-lite';
import { writeEncryptedCredential, readEncryptedCredential } from './vault.js';

export const CRED_FILE = path.join(os.homedir(), '.mobaxterm-mcp', 'credentials.json');
const ENV_MASTER = 'MOBAXTERM_MASTER_PASSWORD';
const ENV_CRED = 'MOBAXTERM_CREDENTIALS_FILE';
const PLACEHOLDER = '__PLEASE_FILL__';

// ============ 凭据文件（主密码落盘） ============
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

// 把主密码以密文写盘：密文 + 独立随机密钥文件，二者分离存放。
export function saveEncryptedMasterPassword(masterPassword) {
  const file = process.env[ENV_CRED] || CRED_FILE;
  return writeEncryptedCredential(file, masterPassword);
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

// ============ 通用校验 ============
// MobaXterm 允许密码中出现 @ 和 _ 作为 base64 的 +/- 替身
function b64Moba(s) {
  return Buffer.from(s.replace(/@/g, '+').replace(/_/g, '/'), 'base64');
}

// 判断解密结果是否像真实密码：合法 UTF-8、可打印、长度合理、无控制字符
export function looksLikePassword(bufOrStr) {
  let text;
  if (Buffer.isBuffer(bufOrStr)) {
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(bufOrStr);
    } catch {
      return false;
    }
  } else {
    text = String(bufOrStr);
  }
  if (!text || text.length > 512) return false;
  if (text.includes('\uFFFD')) return false; // 非法 UTF-8 被替换后的占位符
  // 只接受可见 ASCII 与常见中文标点/汉字，避免乱码被误判为密码
  return /^[\x20-\x7e\u4e00-\u9fff\u3000-\u303f\uff01-\uff5e]+$/.test(text);
}

// ============ 各版本加密格式（按版本兼容） ============
// 格式一览：
//   ① MobaXterm v25+（26.x 实测）："_@" + 16 字符随机 IV + base64(AES-256-CFB8)   — 需主密码
//   ② MobaXterm ≤ v24（设了主密码） ：base64(AES-256-CFB8)，IV = AES-ECB(key, 16 个 0) — 需主密码
//   ③ MobaXterm 旧版未设主密码       ：16 字节字符表替换混淆（无 AES）               — 自动解密
//   ④ 极少数明文存储                ：直接可读文本                                 — 直接用

// ---------- ① + ②：主密码 AES 格式（v24 / v25+） ----------
function masterKey(masterPassword) {
  return crypto.createHash('sha512').update(Buffer.from(masterPassword, 'utf8')).digest().subarray(0, 32);
}

// 仅用主密码解密：v25+ 行内随机 IV；≤v24 固定 IV（AES-ECB(key, 零块)）。
export function decryptWithMaster(stored, masterPassword) {
  if (!masterPassword) throw new Error('缺少主密码');
  const key = masterKey(masterPassword);
  const val = String(stored).trim();
  if (val.startsWith('_@') && val.length >= 20) {
    // v25+ 格式：前 20 个字符（_@ + 16 字符 IV + 2 对齐字符）对应 15 字节头部
    const iv = Buffer.from(val.slice(2, 18), 'latin1');
    const ct = b64Moba(val.slice(20));
    const d = crypto.createDecipheriv('aes-256-cfb8', key, iv);
    return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
  }
  // ≤v24 格式：IV = AES-256-ECB(key, 16 个零字节)
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null);
  ecb.setAutoPadding(false);
  const iv = Buffer.concat([ecb.update(Buffer.alloc(16)), ecb.final()]);
  const d = crypto.createDecipheriv('aes-256-cfb8', key, iv);
  return Buffer.concat([d.update(b64Moba(val)), d.final()]).toString('utf8');
}

// 兼容旧名：等价于按版本自动分派的“主密码解密”。
export function decryptOne(stored, masterPassword) {
  return decryptWithMaster(stored, masterPassword);
}

// ---------- ③：旧版未设主密码的字符表混淆算法 ----------
const LEGACY_KEY_SEED = '0d5e9n1348/U2+67';
const LEGACY_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/';

function repeatTo20(s) {
  let out = String(s ?? '');
  while (out.length < 20) out += out;
  return out;
}

// 生成旧版混淆用 16 字节字符表。
// - Passwords（会话密码）：传 sysHostname/sysUsername + connHostname/connUsername
// - Credentials（凭据）：只传 sessionP（ini [Misc] 里的 SessionP）
export function craftLegacyKey({ sysHostname = '', sysUsername = '', connHostname, connUsername, sessionP } = {}) {
  let space;
  if (connHostname != null && connUsername != null) {
    const s1 = repeatTo20(`${sysUsername}${sysHostname}`);
    const s2 = repeatTo20(`${connUsername}${connHostname}`);
    space = [s1.toUpperCase(), s2.toUpperCase(), s1.toLowerCase(), s2.toLowerCase()];
  } else {
    const s = repeatTo20(String(sessionP ?? ''));
    space = [s.toUpperCase(), s.toUpperCase(), s.toLowerCase(), s.toLowerCase()];
  }
  const key = Buffer.from(LEGACY_KEY_SEED, 'latin1');
  for (let i = 0; i < key.length; i++) {
    const ch = space[(i + 1) % 4][i];
    if (ch === undefined) continue;
    if (!LEGACY_ALPHABET.includes(ch)) continue;
    const code = ch.charCodeAt(0);
    if (key.includes(code)) continue;
    key[i] = code;
  }
  return key;
}

// 旧版混淆解密：过滤干扰字符后每 2 个字符还原 1 字节，查表期间密钥逐次右旋 1 位。
export function decryptLegacyObfuscated(stored, key) {
  const keyBuf = Buffer.isBuffer(key) ? Buffer.from(key) : Buffer.from(String(key), 'latin1');
  const allowed = new Set([...keyBuf]);
  const ct = [];
  for (let i = 0; i < stored.length; i++) {
    const code = stored.charCodeAt(i);
    if (allowed.has(code)) ct.push(code);
  }
  if (ct.length === 0 || ct.length % 2 !== 0) throw new Error('旧版密文字符数不合法');
  let k = Buffer.from(keyBuf);
  const rotate = () => { k = Buffer.concat([k.subarray(k.length - 1), k.subarray(0, k.length - 1)]); };
  const out = [];
  for (let i = 0; i < ct.length; i += 2) {
    const l = k.indexOf(ct[i]); rotate();
    const h = k.indexOf(ct[i + 1]); rotate();
    if (l < 0 || h < 0) throw new Error('字符不在旧版密钥表中');
    out.push((h << 4) | l);
  }
  return Buffer.from(out);
}

// 旧版明文按 ANSI（中文系统为 GBK）存储：优先 UTF-8，再按 GB18030 回退。
function decodeLegacyText(buf) {
  if (!buf || buf.length === 0) return '';
  try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { /* 非 UTF-8 */ }
  try { return iconv.decode(buf, 'gb18030'); } catch { /* 非 GBK */ }
  return buf.toString('latin1');
}

// ============ ini 元信息与系统身份 ============
function readIniMeta(txt) {
  const meta = { sessionP: null, computer: '', account: '', masterMarked: false };
  let sec = '';
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (!/^misc$/i.test(sec)) continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const k = t.slice(0, eq).trim();
    const v = t.slice(eq + 1).trim();
    if (/^SessionP$/i.test(k)) meta.sessionP = v;
    else if (/^MPSetComputer$/i.test(k)) meta.computer = v;
    else if (/^MPSetAccount$/i.test(k)) meta.account = v;
    if (/^(SessionPWD|MPSetDate|MPSetAccount|MPSetComputer)$/i.test(k)) meta.masterMarked = true;
  }
  return meta;
}

function currentSystemUser() {
  try { return os.userInfo().username; } catch { return process.env.USERNAME || process.env.USER || ''; }
}

// 旧版混淆依赖「生成 ini 时的计算机名 + 用户名」，只可能在本机命中。
function systemIdentities(meta = {}) {
  const list = [];
  const push = (hostname, username) => {
    const id = { hostname: hostname || '', username: username || '' };
    if (!list.some((x) => x.hostname === id.hostname && x.username === id.username)) list.push(id);
  };
  push(os.hostname(), currentSystemUser());
  if (meta.computer || meta.account) push(meta.computer || os.hostname(), meta.account || currentSystemUser());
  return list;
}

// 解析 Passwords 段的键：`user@host` 或 `port:user@host`（如 ssh22:root@1.2.3.4）
function parsePasswordsKey(key) {
  const at = key.lastIndexOf('@');
  if (at < 0) return { user: '', host: key };
  const left = key.slice(0, at);
  const colon = left.indexOf(':');
  return { user: colon >= 0 ? left.slice(colon + 1) : left, host: key.slice(at + 1) };
}

function legacyKeyCandidates(ctx = {}) {
  const keys = [];
  const push = (k) => { if (k && !keys.some((x) => x.equals(k))) keys.push(k); };
  if (ctx.connHostname && ctx.connUsername) {
    for (const id of ctx.identities || systemIdentities(ctx.meta || {})) {
      push(craftLegacyKey({
        sysHostname: id.hostname,
        sysUsername: id.username,
        connHostname: ctx.connHostname,
        connUsername: ctx.connUsername,
      }));
    }
  }
  if (ctx.sessionP) push(craftLegacyKey({ sessionP: ctx.sessionP }));
  return keys;
}

// ============ 统一入口：按版本自动识别并解密 ============
// ctx: { masterPassword, connHostname, connUsername, sessionP, identities, masterMarked }
// 返回明文字符串；无法识别返回 null。绝不抛异常、不写日志。
export function decryptAuto(stored, ctx = {}) {
  if (typeof stored !== 'string') return null;
  const val = stored.trim();
  if (!val) return null;

  // ① v25+ 行内随机 IV：必须以主密码解密
  if (val.startsWith('_@') && val.length >= 20) {
    if (!ctx.masterPassword) return null;
    try {
      const plain = decryptWithMaster(val, ctx.masterPassword);
      return looksLikePassword(plain) ? plain : null;
    } catch { return null; }
  }

  // ② ≤v24 固定 IV：尝试主密码
  if (ctx.masterPassword) {
    try {
      const plain = decryptWithMaster(val, ctx.masterPassword);
      if (looksLikePassword(plain)) return plain;
    } catch { /* 交给后续格式 */ }
  }

  // ③ 旧版字符表混淆（免费版 / 未设主密码）
  for (const key of legacyKeyCandidates(ctx)) {
    try {
      const text = decodeLegacyText(decryptLegacyObfuscated(val, key));
      if (looksLikePassword(text)) return text;
    } catch { /* 换下一个密钥 */ }
  }

  // ④ 明文回退：ini 未标记主密码，或该值不具备密文特征时直接使用
  if (looksLikePassword(val)) {
    const looksCipher = /^[A-Za-z0-9+/@_]{12,}={0,2}$/.test(val) && val.length % 4 === 0;
    if (!ctx.masterMarked || !looksCipher) return val;
  }
  return null;
}

// ============ 首次使用检测 / 主密码校验 ============
// 首次使用检测：判断 ini 里是否存在主密码加密条目（区分 v25+ 与旧版格式）。
export function detectMasterPasswordRequired(iniPath, decode) {
  if (!fs.existsSync(iniPath)) {
    return { 需要主密码: false, 加密条目数: 0, 密码条目数: 0, 主密码标记: false, 依据: '未找到 MobaXterm.ini' };
  }
  const txt = readIniText(iniPath, decode);
  const meta = readIniMeta(txt);
  const identities = systemIdentities(meta);
  let sec = '';
  let total = 0;
  let v25 = 0;
  let v24 = 0;
  let legacy = 0;
  let plain = 0;
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (sec !== '密码' && sec !== 'Passwords') continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const key = t.slice(0, eq).trim();
    const val = t.slice(eq + 1).trim();
    if (!val) continue;
    total++;
    if (val.startsWith('_@')) { v25++; continue; }
    const { user, host } = parsePasswordsKey(key);
    let okLegacy = false;
    for (const k of legacyKeyCandidates({ identities, sessionP: meta.sessionP, connUsername: user || undefined, connHostname: host || undefined })) {
      try {
        if (looksLikePassword(decodeLegacyText(decryptLegacyObfuscated(val, k)))) { okLegacy = true; break; }
      } catch { /* 继续 */ }
    }
    if (okLegacy) { legacy++; continue; }
    // v24 密文是纯 base64（@/_ 替身、长度 4 的倍数）；与“形似 base64 的明文”只能靠主密码试解区分
    if (/^[A-Za-z0-9+/@_]{12,}={0,2}$/.test(val) && val.length % 4 === 0) v24++;
    else plain++;
  }
  const need = v25 > 0;
  const encrypted = v25 + v24;
  let 依据;
  if (need && meta.masterMarked) 依据 = `发现 ${v25} 条 v25+ 主密码加密条目，且 ini 中存在主密码设置标记`;
  else if (need) 依据 = `发现 ${v25} 条以 _@ 开头的主密码加密条目（v25+ 格式）`;
  else if (legacy > 0) 依据 = `未发现 v25+ 主密码加密条目；${legacy} 条为旧版字符表混淆，可本地自动解密`;
  else if (v24 > 0) 依据 = `未发现 _@ 前缀；有 ${v24} 条疑似旧版（≤v24）主密码加密条目，如设置过主密码可手动配置`;
  else 依据 = '未发现需主密码解密的条目';
  return {
    需要主密码: need,
    加密条目数: encrypted,
    密码条目数: total,
    主密码标记: meta.masterMarked,
    疑似旧版主密码条目数: v24,
    旧版混淆条目数: legacy,
    明文条目数: plain,
    依据,
  };
}

// 用主密码试解全部记录，统计「像真实密码」的条数，判断主密码是否正确。
// 只走 AES 主密码格式（v25+ / v24）；不输出任何明文，只返回计数与判断依据。
export function checkMasterPassword(iniPath, masterPassword, decode) {
  if (!masterPassword || !fs.existsSync(iniPath)) {
    return { 正确: false, 可解密条数: 0, 总条目数: 0 };
  }
  const txt = readIniText(iniPath, decode);
  let sec = '';
  let ok = 0;
  let total = 0;
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (sec !== '密码' && sec !== 'Passwords') continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const val = t.slice(eq + 1).trim();
    if (!val) continue;
    total++;
    try {
      const plain = decryptWithMaster(val, masterPassword);
      if (looksLikePassword(plain)) ok++;
    } catch { /* 解码失败，继续下一条 */ }
  }
  // 允许少量条目因特殊字符/旧版混淆而失败，命中过半即认为主密码正确
  const correct = total > 0 && ok > 0 && ok * 2 >= total;
  return { 正确: correct, 可解密条数: ok, 总条目数: total };
}

// 兼容旧调用：返回主密码是否正确（只判断，不输出明文）。
export function verifyMasterPassword(iniPath, masterPassword, decode) {
  return checkMasterPassword(iniPath, masterPassword, decode).正确;
}

// ============ 批量读取会话密码 ============
// 按 GBK/UTF-8 解码 ini，解析 [密码]（中文版）或 [Passwords]（英文版）段。
// 自动兼容各版本加密格式；无主密码时也能解出旧版混淆/明文条目。
// 返回 Map，键统一为「user@host」「port:user@host」形式。
export function loadDecryptedPasswords(iniPath, masterPassword, decode) {
  if (!fs.existsSync(iniPath)) return new Map();
  const txt = readIniText(iniPath, decode);
  const meta = readIniMeta(txt);
  const identities = systemIdentities(meta);
  const baseCtx = {
    masterPassword: masterPassword || null,
    sessionP: meta.sessionP,
    identities,
    masterMarked: meta.masterMarked,
  };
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
    if (!key || !val) continue;
    const { user, host } = parsePasswordsKey(key);
    const plain = decryptAuto(val, {
      ...baseCtx,
      connUsername: user || undefined,
      connHostname: host || undefined,
    });
    if (plain) map.set(key.toLowerCase(), plain);
  }
  return map;
}

// 解析 [Credentials] / [凭据] 段：`名称=用户名:密文`。
// 旧版用 SessionP 派生字符表混淆；新版用主密码 AES。返回 Map：名称 -> { username, password }。
export function loadDecryptedCredentials(iniPath, masterPassword, decode) {
  if (!fs.existsSync(iniPath)) return new Map();
  const txt = readIniText(iniPath, decode);
  const meta = readIniMeta(txt);
  const baseCtx = {
    masterPassword: masterPassword || null,
    sessionP: meta.sessionP,
    identities: systemIdentities(meta),
    masterMarked: meta.masterMarked,
  };
  const map = new Map();
  let sec = '';
  for (const line of txt.split(/\r?\n/)) {
    const t = line.trim();
    if (/^\[/.test(t)) { sec = t.slice(1, -1); continue; }
    if (!/^(credentials|凭据)$/i.test(sec)) continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    const name = t.slice(0, eq).trim();
    const rest = t.slice(eq + 1).trim();
    if (!name || !rest) continue;
    const colon = rest.indexOf(':');
    if (colon < 0) continue;
    const username = rest.slice(0, colon);
    const enc = rest.slice(colon + 1);
    const plain = decryptAuto(enc, baseCtx);
    if (plain) map.set(name, { username, password: plain });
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
