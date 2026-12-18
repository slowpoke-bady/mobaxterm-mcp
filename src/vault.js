import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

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

// 密钥派生：随机密钥文件 + 本机指纹 + 随机盐，scrypt 高成本派生 AES-256 密钥。
function deriveKey(vaultKey, saltHex) {
  return crypto.scryptSync(
    Buffer.from(`${vaultKey}:${machineFingerprint()}`, 'utf8'),
    Buffer.from(saltHex, 'hex'),
    32,
    { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: 512 * 1024 * 1024 }
  );
}

// 加密任意明文，返回「密钥文件专用密钥」与「可写入凭据文件的密文载荷」。
export function encryptVault(plain) {
  const vaultKey = crypto.randomBytes(32).toString('hex');
  const salt = crypto.randomBytes(16).toString('hex');
  const iv = crypto.randomBytes(12).toString('hex');
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(vaultKey, salt), Buffer.from(iv, 'hex'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plain, 'utf8')), cipher.final()]);
  return {
    vaultKey,
    payload: {
      version: 2,
      scheme: 'aes-256-gcm+scrypt+machine-bound',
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
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      deriveKey(vaultKey.trim(), payload.salt),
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

export function keyFilePath(credFile) {
  return path.join(path.dirname(credFile), '.vault.key');
}

// 写入加密凭据：密钥与密文分开放置，二者缺一不可解密。
export function writeEncryptedCredential(credFile, plain) {
  const { vaultKey, payload } = encryptVault(plain);
  const dir = path.dirname(credFile);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const keyFile = keyFilePath(credFile);
  fs.writeFileSync(keyFile, vaultKey, { mode: 0o600 });
  fs.writeFileSync(credFile, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
  return { credFile, keyFile, scheme: payload.scheme };
}

// 读取并解密凭据；任何异常都视为「未配置」。
export function readEncryptedCredential(credFile) {
  try {
    const payload = JSON.parse(fs.readFileSync(credFile, 'utf8'));
    const vaultKey = fs.readFileSync(keyFilePath(credFile), 'utf8');
    return decryptVault(payload, vaultKey);
  } catch {
    return null;
  }
}
