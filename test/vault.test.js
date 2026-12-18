import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { encryptVault, decryptVault, writeEncryptedCredential, readEncryptedCredential } from '../src/vault.js';
import { detectMasterPasswordRequired, verifyMasterPassword, migrateLegacyCredential, loadMasterPassword } from '../src/credentials.js';

// 生成 MobaXterm v25+ 格式密文：_@开头 + 16 字符 IV + base64(密文)
function encryptEntry(master, plain) {
  const key = crypto.createHash('sha512').update(Buffer.from(master, 'utf8')).digest().subarray(0, 32);
  const ivChars = crypto.randomBytes(16).toString('base64').replace(/[^A-Za-z0-9]/g, 'A').slice(0, 16);
  const c = crypto.createCipheriv('aes-256-cfb8', key, Buffer.from(ivChars, 'latin1'));
  const ct = Buffer.concat([c.update(Buffer.from(plain, 'utf8')), c.final()]);
  const header = Buffer.from('/+' + ivChars + 'AA', 'base64');
  return Buffer.concat([header, ct]).toString('base64').replace(/\+/g, '@').replace(/\//g, '_');
}

test('凭据加密：加解密自洽，错误密钥无法解开', () => {
  const { vaultKey, payload } = encryptVault('MyMasterPassword!2026');
  assert.equal(decryptVault(payload, vaultKey), 'MyMasterPassword!2026');
  assert.equal(decryptVault(payload, '0'.repeat(64)), null);
});

test('凭据写盘：文件不含明文，密文与密钥分离', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-vault-'));
  const file = path.join(dir, 'credentials.json');
  try {
    const r = writeEncryptedCredential(file, 'SecretMaster#123');
    const raw = fs.readFileSync(file, 'utf8');
    assert.ok(!raw.includes('SecretMaster#123'));
    assert.ok(raw.includes('aes-256-gcm+scrypt'));
    assert.ok(fs.existsSync(r.keyFile));
    assert.equal(readEncryptedCredential(file), 'SecretMaster#123');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('首次检测：识别主密码加密条目并校验主密码', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-detect-'));
  const ini = path.join(dir, 'MobaXterm.ini');
  const master = 'right-master';
  try {
    fs.writeFileSync(ini, [
      '[Misc]', 'SessionP=131616262614', 'MPSetDate=20261211', '',
      '[Passwords]', `alice@192.0.2.10=${encryptEntry(master, 's3cret')}`, '',
    ].join('\n'));
    const decode = (b) => b.toString('utf8');
    const req = detectMasterPasswordRequired(ini, decode);
    assert.equal(req.需要主密码, true);
    assert.equal(req.加密条目数, 1);
    assert.equal(req.主密码标记, true);
    assert.equal(verifyMasterPassword(ini, master, decode), true);
    assert.equal(verifyMasterPassword(ini, 'wrong-master', decode), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('手动写入明文：使用时自动检测并加密覆盖，明文从文件移除', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-migrate-'));
  const file = path.join(dir, 'credentials.json');
  const oldCred = process.env.MOBAXTERM_CREDENTIALS_FILE;
  const oldMaster = process.env.MOBAXTERM_MASTER_PASSWORD;
  try {
    fs.writeFileSync(file, JSON.stringify({ masterPassword: 'manual-plaintext-123' }), 'utf8');
    process.env.MOBAXTERM_CREDENTIALS_FILE = file;
    delete process.env.MOBAXTERM_MASTER_PASSWORD;
    const r = migrateLegacyCredential(file);
    assert.equal(r.migrated, true);
    const raw = fs.readFileSync(file, 'utf8');
    assert.ok(!raw.includes('manual-plaintext-123'));
    assert.ok(raw.includes('ciphertext'));
    assert.equal(readEncryptedCredential(file), 'manual-plaintext-123');
    assert.equal(loadMasterPassword(), 'manual-plaintext-123');
  } finally {
    if (oldCred === undefined) delete process.env.MOBAXTERM_CREDENTIALS_FILE;
    else process.env.MOBAXTERM_CREDENTIALS_FILE = oldCred;
    if (oldMaster === undefined) delete process.env.MOBAXTERM_MASTER_PASSWORD;
    else process.env.MOBAXTERM_MASTER_PASSWORD = oldMaster;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('首次检测：无主密码加密条目时返回无需主密码', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-nodetect-'));
  const ini = path.join(dir, 'MobaXterm.ini');
  try {
    fs.writeFileSync(ini, '[Passwords]\nalice@192.0.2.10=plainvalue\n', 'utf8');
    const req = detectMasterPasswordRequired(ini, (b) => b.toString('utf8'));
    assert.equal(req.需要主密码, false);
    assert.equal(req.加密条目数, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
