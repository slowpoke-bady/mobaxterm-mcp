import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { encryptBackup, decryptBackup, exportBackupFile, importBackupFile } from '../src/backup.js';
import { writeEncryptedCredential, readEncryptedCredential, keyFilePath, resolveBackend } from '../src/vault.js';

const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'moba-p2-'));

test('凭据加密备份：闭环、错误口令、篡改检测', () => {
  const payload = encryptBackup('master-secret-value', 'backup-pass-123');
  const raw = JSON.stringify(payload);
  assert.ok(!raw.includes('master-secret-value'), '备份文件不得包含明文');
  assert.equal(payload.type, 'mobaxterm-mcp-backup');
  assert.equal(decryptBackup(payload, 'backup-pass-123'), 'master-secret-value');
  assert.equal(decryptBackup(payload, 'wrong-pass-123'), null);
  const tampered = { ...payload, ciphertext: (payload.ciphertext[0] === '0' ? '1' : '0') + payload.ciphertext.slice(1) };
  assert.equal(decryptBackup(tampered, 'backup-pass-123'), null);
  assert.equal(decryptBackup({ version: 1 }, 'backup-pass-123'), null);
  assert.throws(() => encryptBackup('x', 'short'), /至少 8 位/);

  const dir = tmpDir();
  try {
    const file = path.join(dir, 'moba.bak.json');
    exportBackupFile(file, 'master-secret-value', 'backup-pass-123');
    assert.ok(!fs.readFileSync(file, 'utf8').includes('master-secret-value'));
    assert.equal(importBackupFile(file, 'backup-pass-123'), 'master-secret-value');
    assert.equal(importBackupFile(file, 'bad-pass-12345'), null);
    assert.equal(importBackupFile(path.join(dir, 'missing.json'), 'backup-pass-123'), null);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('凭据存储后端：portable 不绑定本机、machine 绑定本机，切换后仍能读取', () => {
  const dir = tmpDir();
  try {
    const cred = path.join(dir, 'credentials.json');
    const r1 = writeEncryptedCredential(cred, 'pw-portable', { backend: 'portable' });
    assert.equal(r1.backend, 'portable');
    assert.equal(r1.scheme, 'aes-256-gcm+scrypt+portable');
    assert.equal(path.basename(r1.keyFile), '.vault.key');
    assert.equal(JSON.parse(fs.readFileSync(cred, 'utf8')).scheme, 'aes-256-gcm+scrypt+portable');
    assert.equal(readEncryptedCredential(cred), 'pw-portable');

    const r2 = writeEncryptedCredential(cred, 'pw-machine', { backend: 'machine' });
    assert.equal(r2.scheme, 'aes-256-gcm+scrypt+machine-bound');
    assert.equal(readEncryptedCredential(cred), 'pw-machine');

    // 模拟另一台机器：portable 载荷在机器指纹变化后仍可解
    writeEncryptedCredential(cred, 'pw-move', { backend: 'portable' });
    assert.equal(keyFilePath(cred, 'portable'), path.join(dir, '.vault.key'));
    assert.equal(readEncryptedCredential(cred), 'pw-move');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('凭据存储后端：Windows DPAPI 包裹密钥并可用当前用户解密', { skip: process.platform !== 'win32' }, () => {
  const dir = tmpDir();
  try {
    const cred = path.join(dir, 'credentials.json');
    const r = writeEncryptedCredential(cred, 'pw-dpapi', { backend: 'dpapi' });
    assert.equal(r.backend, 'dpapi');
    assert.equal(r.scheme, 'aes-256-gcm+scrypt+dpapi');
    assert.equal(path.basename(r.keyFile), '.vault.key.dpapi');
    assert.ok(fs.existsSync(path.join(dir, '.vault.key.dpapi')));
    assert.ok(!fs.existsSync(path.join(dir, '.vault.key')));
    assert.equal(readEncryptedCredential(cred), 'pw-dpapi');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('后端选择：非法值报错、dpapi 仅在 Windows 可用', () => {
  assert.throws(() => resolveBackend('unknown-backend'), /不支持的凭据存储后端/);
  assert.equal(resolveBackend('portable'), 'portable');
  if (process.platform !== 'win32') {
    assert.throws(() => resolveBackend('dpapi'), /仅支持 Windows/);
  }
});

test('MCP 弹窗授权：窗口拒绝则不执行，勾选授权后才继续并记入审计', async () => {
  const dir = tmpDir();
  const ini = path.join(dir, 'MobaXterm.ini');
  const audit = path.join(dir, 'audit.log');
  fs.writeFileSync(ini, '[Bookmarks]\nSubRep=\nImgNum=1\nvm=#109#0%127.0.0.1%1%root%%x\n');
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['src/index.js', '--ini', ini],
    cwd: process.cwd(),
    env: { ...process.env, MOBAXTERM_AUDIT_LOG: audit, MOBAXTERM_MASTER_PASSWORD: '' },
    stderr: 'pipe',
  });
  const client = new Client({ name: 'elicit-test', version: '1.0.0' }, { capabilities: { elicitation: {} } });
  const popups = [];
  let mode = 'decline';
  client.setRequestHandler(ElicitRequestSchema, async (req) => {
    popups.push(req);
    if (mode === 'accept') return { action: 'accept', content: { authorize: true } };
    if (mode === 'accept-string') return { action: 'accept', content: { authorize: 'Yes' } };
    return { action: 'decline', content: { authorize: false } };
  });
  try {
    await client.connect(transport);

    // 1) 拒绝弹窗：命令不执行
    mode = 'decline';
    const r1 = await client.callTool({ name: 'ssh_exec', arguments: { session: 'vm', command: 'touch /tmp/p2_probe' } });
    const d1 = JSON.parse(r1.content[0].text);
    assert.equal(d1.已执行, false);
    assert.equal(d1.需要授权, true);
    assert.equal(popups.length, 1);
    assert.ok(popups[0].params.message.includes('touch /tmp/p2_probe'));
    assert.ok(popups[0].params.message.includes('是否授权执行'));

    // 2) 通过弹窗：进入连接阶段（本测试目标端口 1 无法连接，但不应再返回“需要授权”）
    mode = 'accept';
    const r2 = await client.callTool({ name: 'ssh_exec', arguments: { session: 'vm', command: 'touch /tmp/p2_probe' } });
    const d2 = JSON.parse(r2.content[0].text);
    assert.notEqual(d2.需要授权, true);
    assert.equal(popups.length, 2);

    // 2b) 部分客户端把 boolean 勾选回传成字符串 "Yes"，也应视为已授权
    mode = 'accept-string';
    const r2b = await client.callTool({ name: 'ssh_exec', arguments: { session: 'vm', command: 'touch /tmp/p2_probe' } });
    const d2b = JSON.parse(r2b.content[0].text);
    assert.notEqual(d2b.需要授权, true);
    assert.equal(popups.length, 3);

    // 3) 审计日志：未授权一条 + 已授权后执行失败一条（来源为弹窗）
    const auditRes = await client.callTool({ name: 'audit_tail', arguments: { limit: 20 } });
    const entries = JSON.parse(auditRes.content[0].text);
    const list = entries.记录 || entries.entries || entries.最近记录 || [];
    assert.ok(Array.isArray(list) && list.length >= 2, `审计记录不足：${JSON.stringify(entries).slice(0, 300)}`);
    assert.ok(list.some((e) => e.决策 === '未授权-未执行'));
    assert.ok(list.some((e) => e.授权来源 === 'elicit弹窗'));
    assert.ok(JSON.stringify(entries).includes('touch /tmp/p2_probe'));
  } finally {
    await client.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
