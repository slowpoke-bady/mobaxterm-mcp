import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

// 本机指纹：只用于把加密结果与当前机器/用户绑定，不会写入凭据文件。
function machineFingerprint() {
  const parts = [
    os.platform(),
    os.arch(),
    os.hostname(),
    os.userInfo?.().username || '',
    os.homedir(),
    process.env.COMPUTERNAME || '',
    process.env.USERNAME || '',
  ];
  return crypto.createHash('sha256').update(parts.join('|')).digest('hex');
}

const KDF = { name: 'scrypt', N: 131072, r: 8, p: 1 };
export const BACKENDS = ['machine', 'portable', 'dpapi'];
const SCHEMES = {
  machine: 'aes-256-gcm+scrypt+machine-bound',
  portable: 'aes-256-gcm+scrypt+portable',
  dpapi: 'aes-256-gcm+scrypt+dpapi',
};

// 当前存储后端：默认 machine（本机绑定）；可用环境变量 MOBAXTERM_VAULT_BACKEND 切换
export function resolveBackend(explicit) {
  const b = String(explicit || process.env.MOBAXTERM_VAULT_BACKEND || 'machine').trim().toLowerCase();
  if (!BACKENDS.includes(b)) {
    throw new Error(`不支持的凭据存储后端：${b}（可选：${BACKENDS.join(' / ')}）`);
  }
  if (b === 'dpapi' && process.platform !== 'win32') {
    throw new Error('dpapi 存储后端仅支持 Windows');
  }
  return b;
}

// 从载荷推断后端（兼容旧版无 scheme 的机器绑定格式）
function inferBackend(payload) {
  const scheme = String(payload?.scheme || '');
  if (scheme.includes('+dpapi')) return 'dpapi';
  if (scheme.includes('+portable')) return 'portable';
  return 'machine';
}

// Windows DPAPI：用当前 Windows 用户凭据加密/解密密钥（无需额外口令，换机/换用户无法解密）
// 直接调用 .NET ProtectedData（Add-Type 加载程序集），不依赖 PowerShell 安全模块的自动加载，
// 避免在 PSModulePath 被改写（如 CI runner）的机器上出现 CouldNotAutoloadMatchingModule。
function dpapiProtect(text) {
  if (process.platform !== 'win32') throw new Error('DPAPI 仅支持 Windows');
  const out = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command',
      'Add-Type -AssemblyName System.Security; $b = [Text.Encoding]::UTF8.GetBytes($env:MOBAXTERM_DPAPI_IN); $p = [Security.Cryptography.ProtectedData]::Protect($b, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($p)'],
    { env: { ...process.env, MOBAXTERM_DPAPI_IN: text }, encoding: 'utf8', windowsHide: true }
  );
  const v = out.trim();
  if (!v) throw new Error('DPAPI 加密失败（PowerShell 返回为空）');
  return v;
}

function dpapiUnprotect(text) {
  if (process.platform !== 'win32') throw new Error('DPAPI 仅支持 Windows');
  const out = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command',
      'Add-Type -AssemblyName System.Security; $b = [Convert]::FromBase64String($env:MOBAXTERM_DPAPI_IN); $p = [Security.Cryptography.ProtectedData]::Unprotect($b, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($p)'],
    { env: { ...process.env, MOBAXTERM_DPAPI_IN: text }, encoding: 'utf8', windowsHide: true }
  );
  return Buffer.from(out.trim(), 'base64').toString('utf8');
}

// 密钥派生：随机密钥文件 + 盐 + scrypt 高成本派生 AES-256 密钥。
// machine 后端额外混入本机指纹；portable / dpapi 不混入（dpapi 由系统保护密钥）。
function deriveKey(vaultKey, saltHex, backend = 'machine') {
  const material = backend === 'machine'
    ? `${vaultKey}:${machineFingerprint()}`
    : `${vaultKey}:${backend}`;
  return crypto.scryptSync(
    Buffer.from(material, 'utf8'),
    Buffer.from(saltHex, 'hex'),
    32,
    { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: 512 * 1024 * 1024 }
  );
}

// 加密任意明文，返回「密钥文件专用密钥」与「可写入凭据文件的密文载荷」。
export function encryptVault(plain, { backend = resolveBackend() } = {}) {
  const mode = resolveBackend(backend);
  const vaultKey = crypto.randomBytes(32).toString('hex');
  const salt = crypto.randomBytes(16).toString('hex');
  const iv = crypto.randomBytes(12).toString('hex');
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(vaultKey, salt, mode), Buffer.from(iv, 'hex'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plain, 'utf8')), cipher.final()]);
  return {
    vaultKey,
    backend: mode,
    payload: {
      version: 2,
      scheme: SCHEMES[mode],
      kdf: KDF,
      salt,
      iv,
      tag: cipher.getAuthTag().toString('hex'),
      ciphertext: ciphertext.toString('hex'),
    },
  };
}

// 用独立密钥文件解密凭据载荷；失败返回 null（不抛异常、不输出明文）。
export function decryptVault(payload, vaultKey) {
  try {
    if (!payload || payload.version !== 2 || !vaultKey) return null;
    const backend = inferBackend(payload);
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      deriveKey(vaultKey.trim(), payload.salt, backend),
      Buffer.from(payload.iv, 'hex')
    );
    decipher.setAuthTag(Buffer.from(payload.tag, 'hex'));
    return Buffer.concat([
      decipher.update(Buffer.from(payload.ciphertext, 'hex')),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    return null;
  }
}

export function keyFilePath(credFile, backend = 'machine') {
  return path.join(path.dirname(credFile), backend === 'dpapi' ? '.vault.key.dpapi' : '.vault.key');
}

// 写入加密凭据：密钥与密文分开放置，二者缺一不可解密。
export function writeEncryptedCredential(credFile, plain, { backend } = {}) {
  const mode = resolveBackend(backend);
  const { vaultKey, payload } = encryptVault(plain, { backend: mode });
  const dir = path.dirname(credFile);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const keyFile = keyFilePath(credFile, mode);
  if (mode === 'dpapi') {
    const wrapped = dpapiProtect(vaultKey);
    fs.writeFileSync(keyFile, wrapped + '\n', { mode: 0o600 });
  } else {
    fs.writeFileSync(keyFile, vaultKey, { mode: 0o600 });
  }
  fs.writeFileSync(credFile, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
  return { credFile, keyFile, scheme: payload.scheme, backend: mode };
}

// 读取并解密凭据；任何异常都视为「未配置」。
export function readEncryptedCredential(credFile) {
  try {
    const payload = JSON.parse(fs.readFileSync(credFile, 'utf8'));
    if (!payload || payload.version !== 2) return null;
    const backend = inferBackend(payload);
    let vaultKey = fs.readFileSync(keyFilePath(credFile, backend), 'utf8').trim();
    if (backend === 'dpapi') vaultKey = dpapiUnprotect(vaultKey);
    return decryptVault(payload, vaultKey);
  } catch {
    return null;
  }
}
