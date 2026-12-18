// 凭据加密备份/恢复：用独立备份口令派生密钥（scrypt + AES-256-GCM），
// 生成的备份文件不含任何明文密码，可安全拷贝到新机器后恢复。
import fs from 'node:fs';
import crypto from 'node:crypto';

const KDF = { name: 'scrypt', N: 131072, r: 8, p: 1 };
const SCRYPT_OPTS = { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: 512 * 1024 * 1024 };
const TYPE = 'mobaxterm-mcp-backup';

function deriveBackupKey(passphrase, saltHex) {
  return crypto.scryptSync(Buffer.from(String(passphrase || ''), 'utf8'), Buffer.from(saltHex, 'hex'), 32, SCRYPT_OPTS);
}

// 加密备份载荷：明文只进入 AES-GCM 密文，返回可 JSON 序列化的对象。
export function encryptBackup(plain, passphrase) {
  const pwd = String(passphrase || '');
  if (pwd.length < 8) throw new Error('备份口令至少 8 位（建议使用高强度口令）');
  const salt = crypto.randomBytes(16).toString('hex');
  const iv = crypto.randomBytes(12).toString('hex');
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveBackupKey(pwd, salt), Buffer.from(iv, 'hex'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plain, 'utf8')), cipher.final()]);
  return {
    version: 1,
    type: TYPE,
    scheme: 'aes-256-gcm+scrypt',
    kdf: KDF,
    salt,
    iv,
    tag: cipher.getAuthTag().toString('hex'),
    ciphertext: ciphertext.toString('hex'),
    createdAt: new Date().toISOString(),
  };
}

// 解密备份载荷：口令错误/文件被篡改/格式不符时返回 null（不抛异常、不输出明文）。
export function decryptBackup(payload, passphrase) {
  try {
    if (!payload || payload.version !== 1 || payload.type !== TYPE) return null;
    if (!payload.salt || !payload.iv || !payload.tag || !payload.ciphertext) return null;
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      deriveBackupKey(passphrase, payload.salt),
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

export function exportBackupFile(file, plain, passphrase) {
  const payload = encryptBackup(plain, passphrase);
  fs.writeFileSync(file, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
  return { file, createdAt: payload.createdAt };
}

export function importBackupFile(file, passphrase) {
  let payload;
  try {
    payload = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
  return decryptBackup(payload, passphrase);
}
