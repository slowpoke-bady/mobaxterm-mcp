import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import iconv from 'iconv-lite';
import {
  loadDecryptedPasswords,
  loadDecryptedCredentials,
  passwordForSession,
  detectMasterPasswordRequired,
  checkMasterPassword,
  craftLegacyKey,
  decryptAuto,
} from '../src/credentials.js';

const LEGACY_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/';

// ---------- 测试用加密器（与 MobaXterm 各版本算法一一对应） ----------

// ≤ v24 设了主密码：固定 IV = AES-ECB(key, 16 个 0)，AES-256-CFB8，base64（@/_ 替换 +/-）
function encryptV24(master, plain) {
  const key = crypto.createHash('sha512').update(Buffer.from(master, 'utf8')).digest().subarray(0, 32);
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null);
  ecb.setAutoPadding(false);
  const iv = Buffer.concat([ecb.update(Buffer.alloc(16)), ecb.final()]);
  const c = crypto.createCipheriv('aes-256-cfb8', key, iv);
  const ct = Buffer.concat([c.update(Buffer.from(plain, 'utf8')), c.final()]);
  return ct.toString('base64').replace(/\+/g, '@').replace(/\//g, '_');
}

// v25+：_@ + 16 字符随机 IV + base64(密文)
function encryptV25(master, plain) {
  const key = crypto.createHash('sha512').update(Buffer.from(master, 'utf8')).digest().subarray(0, 32);
  const ivChars = 'AbCdEfGh12345678';
  const c = crypto.createCipheriv('aes-256-cfb8', key, Buffer.from(ivChars, 'latin1'));
  const ct = Buffer.concat([c.update(Buffer.from(plain, 'utf8')), c.final()]);
  const header = Buffer.from('/+' + ivChars + 'AA', 'base64');
  return Buffer.concat([header, ct]).toString('base64').replace(/\+/g, '@').replace(/\//g, '_');
}

// 旧版未设主密码：16 字节字符表混淆 + 非密钥表字符作干扰
function encryptLegacy(plainBuf, keyBuf) {
  let k = Buffer.from(keyBuf);
  const rot = () => { k = Buffer.concat([k.subarray(k.length - 1), k.subarray(0, k.length - 1)]); };
  const ct = [];
  for (const b of plainBuf) {
    ct.push(k[b & 0x0f]); rot();
    ct.push(k[b >> 4]); rot();
  }
  const used = new Set([...k]);
  const noise = [...LEGACY_ALPHABET].map((c) => c.charCodeAt(0)).filter((c) => !used.has(c));
  const out = [];
  let seed = 20261218;
  const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed; };
  for (const b of ct) {
    out.push(noise[rnd() % noise.length]);
    out.push(b);
  }
  out.push(noise[rnd() % noise.length]);
  return Buffer.from(out).toString('latin1');
}

const sysHost = os.hostname();
const sysUser = os.userInfo().username;
const tmpIni = (tag) => path.join(os.tmpdir(), `moba-${tag}-${process.pid}.ini`);
const decode = (b) => b.toString('utf8');

test('v24 及更早：固定 IV 主密码格式可解密并匹配会话', () => {
  const ini = tmpIni('v24');
  const master = 'master-v24-pass';
  fs.writeFileSync(ini, [
    '[Misc]', 'SessionP=165821882556840', 'MPSetDate=20240101', '',
    '[Passwords]',
    `ssh22:root@45.32.110.171=${encryptV24(master, 'Lw3+cZ2s.w@U@f]U')}`,
    `alice@192.0.2.10=${encryptV24(master, 'plain-p@ss!')}`,
    '',
  ].join('\n'));
  try {
    const map = loadDecryptedPasswords(ini, master, decode);
    assert.equal(map.size, 2);
    assert.equal(passwordForSession({ username: 'root', host: '45.32.110.171', port: '22' }, map), 'Lw3+cZ2s.w@U@f]U');
    assert.equal(passwordForSession({ username: 'alice', host: '192.0.2.10', port: '22' }, map), 'plain-p@ss!');
    // 主密码校验必须能识别 v24 格式
    const check = checkMasterPassword(ini, master, decode);
    assert.equal(check.正确, true);
    assert.equal(check.可解密条数, 2);
    assert.equal(checkMasterPassword(ini, 'wrong-master', decode).正确, false);
  } finally {
    fs.unlinkSync(ini);
  }
});

test('v25+：行内随机 IV 格式可解密', () => {
  const ini = tmpIni('v25');
  const master = 'master-v25-pass';
  fs.writeFileSync(ini, [
    '[Misc]', 'MPSetDate=20260201', '',
    '[Passwords]', `root@192.0.2.30=${encryptV25(master, 's3cret-v25')}`, '',
  ].join('\n'));
  try {
    const map = loadDecryptedPasswords(ini, master, decode);
    assert.equal(passwordForSession({ username: 'root', host: '192.0.2.30', port: '22' }, map), 's3cret-v25');
  } finally {
    fs.unlinkSync(ini);
  }
});

test('旧版未设主密码：字符表混淆的 Passwords 段无需主密码即可解密', () => {
  const ini = tmpIni('legacy-passwords');
  const connUser = 'root';
  const connHost = '192.168.2.130';
  const key = craftLegacyKey({ sysHostname: sysHost, sysUsername: sysUser, connUsername: connUser, connHostname: connHost });
  const cipher = encryptLegacy(Buffer.from('legacy-pass-888', 'utf8'), key);
  fs.writeFileSync(ini, [
    '[Misc]', 'SessionP=131616262614', '',
    '[Passwords]',
    `ssh22:${connUser}@${connHost}=${cipher}`,
    '',
  ].join('\n'));
  try {
    const map = loadDecryptedPasswords(ini, null, decode);
    assert.equal(passwordForSession({ username: connUser, host: connHost, port: '22' }, map), 'legacy-pass-888');
    const req = detectMasterPasswordRequired(ini, decode);
    assert.equal(req.需要主密码, false);
    assert.equal(req.旧版混淆条目数, 1);
  } finally {
    fs.unlinkSync(ini);
  }
});

test('旧版未设主密码：字符表混淆的 Credentials 段用 SessionP 派生密钥解密（含中文）', () => {
  const ini = tmpIni('legacy-creds');
  const sessionP = '131616262614';
  const key = craftLegacyKey({ sessionP });
  const cipher = encryptLegacy(iconv.encode('中文密码#123', 'gbk'), key);
  fs.writeFileSync(ini, [
    '[Misc]', `SessionP=${sessionP}`, '',
    '[Credentials]',
    `dev-user=root:${cipher}`,
    '',
  ].join('\n'));
  try {
    const creds = loadDecryptedCredentials(ini, null, decode);
    assert.equal(creds.get('dev-user').username, 'root');
    assert.equal(creds.get('dev-user').password, '中文密码#123');
  } finally {
    fs.unlinkSync(ini);
  }
});

test('明文存储与多版本混存：同一条 ini 全部正确识别', () => {
  const ini = tmpIni('mixed');
  const master = 'mixed-master';
  const key = craftLegacyKey({ sysHostname: sysHost, sysUsername: sysUser, connUsername: 'bob', connHostname: '192.0.2.20' });
  fs.writeFileSync(ini, [
    '[Misc]', 'SessionP=131616262614', 'MPSetDate=20261211', '',
    '[Passwords]',
    `root@192.0.2.10=${encryptV25(master, 'v25-pass')}`,
    `bob@192.0.2.20=${encryptLegacy(Buffer.from('legacy-pass', 'utf8'), key)}`,
    `carol@192.0.2.30=${encryptV24(master, 'v24-pass')}`,
    'dave@192.0.2.40=plain-pass-777',
    '',
  ].join('\n'));
  try {
    const map = loadDecryptedPasswords(ini, master, decode);
    assert.equal(map.size, 4);
    assert.equal(passwordForSession({ username: 'root', host: '192.0.2.10', port: '22' }, map), 'v25-pass');
    assert.equal(passwordForSession({ username: 'bob', host: '192.0.2.20', port: '22' }, map), 'legacy-pass');
    assert.equal(passwordForSession({ username: 'carol', host: '192.0.2.30', port: '22' }, map), 'v24-pass');
    assert.equal(passwordForSession({ username: 'dave', host: '192.0.2.40', port: '22' }, map), 'plain-pass-777');
    const check = checkMasterPassword(ini, master, decode);
    assert.equal(check.正确, true); // 4 条中 2 条主密码 AES 解出，混杂旧版条目不影响判定
  } finally {
    fs.unlinkSync(ini);
  }
});

test('decryptAuto：无主密码时遇到 v25+ 密文不误判为明文', () => {
  const cipher = encryptV25('m', 'should-not-leak').replace(/^_\@/, '_@');
  assert.equal(decryptAuto(cipher, {}), null);
});
