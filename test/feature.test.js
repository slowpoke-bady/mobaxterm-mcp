// 功能增强测试：主机密钥校验（TOFU）、远程后台任务命令构造/解析、审计日志轮转
import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { once } from 'node:events';
import {
  createHostVerifier, fingerprintPublicKey, listKnownHosts, removeKnownHost,
} from '../src/hostkeys.js';
import {
  buildKillCommand, buildListCommand, buildOutputCommand, buildStartCommand, buildStatusCommand,
  parseKill, parseList, parseStatus, shellQuote,
} from '../src/tasks.js';
import { appendAudit, pruneAudit, auditLogPath } from '../src/audit.js';
import { parseSocks5Address } from '../src/forward.js';

function tmpFile(name) {
  return path.join(os.tmpdir(), `mobaxterm-mcp-feat-${process.pid}-${name}`);
}

test('主机指纹：格式稳定且与 OpenSSH 一致（SHA256 Base64 无填充）', () => {
  const key = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  const fp1 = fingerprintPublicKey(key);
  const fp2 = fingerprintPublicKey(key);
  assert.match(fp1, /^SHA256:[A-Za-z0-9+/]+$/);
  assert.ok(!fp1.includes('='));
  assert.equal(fp1, fp2);
});

test('TOFU：首次连接记录指纹并接受，之后一致接受、变化拒绝', async () => {
  const file = tmpFile('known-hosts.json');
  fs.rmSync(file, { force: true });
  const key = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  const fp = fingerprintPublicKey(key);

  const v1 = createHostVerifier({ host: 'h1', port: 22, mode: 'tofu', file });
  await new Promise((res) => v1(key, res));
  const stored = listKnownHosts(file);
  assert.equal(stored.length, 1);
  assert.equal(stored[0].主机, 'h1:22');
  assert.equal(stored[0].指纹, fp);

  // 同指纹再次连接 → 接受
  const v2 = createHostVerifier({ host: 'h1', port: 22, mode: 'tofu', file });
  assert.equal(await new Promise((res) => v2(key, res)), true);

  // 指纹变化（模拟服务器更换 / 中间人）→ 拒绝
  const otherKey = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  assert.equal(await new Promise((res) => v2(otherKey, res)), false);

  fs.rmSync(file, { force: true });
});

test('strict 模式：未记录指纹的主机直接拒绝', async () => {
  const file = tmpFile('known-hosts-strict.json');
  fs.rmSync(file, { force: true });
  const key = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  const v = createHostVerifier({ host: 'h2', port: 2222, mode: 'strict', file });
  assert.equal(await new Promise((res) => v(key, res)), false);
  assert.equal(listKnownHosts(file).length, 0, 'strict 模式不写入指纹');
  fs.rmSync(file, { force: true });
});

test('off 模式：不启用 hostVerifier', () => {
  assert.equal(createHostVerifier({ host: 'h3', port: 22, mode: 'off' }), undefined);
});

test('removeKnownHost：删除指定主机记录', async () => {
  const file = tmpFile('known-hosts-rm.json');
  fs.rmSync(file, { force: true });
  const key = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  const v = createHostVerifier({ host: 'h4', port: 22, mode: 'tofu', file });
  await new Promise((res) => v(key, res));
  assert.ok(removeKnownHost({ host: 'h4', port: 22, file }));
  assert.equal(listKnownHosts(file).length, 0);
  assert.ok(!removeKnownHost({ host: 'h4', port: 22, file }));
  fs.rmSync(file, { force: true });
});

test('后台任务命令构造：shellQuote 与启动/状态/输出/终止命令', () => {
  assert.equal(shellQuote("echo it's"), `'echo it'\\''s'`);

  const start = buildStartCommand('t123', 'sleep 100 && echo done');
  assert.ok(start.includes('nohup sh -c'));
  assert.ok(start.includes("sh -c 'sleep 100 && echo done'"));
  assert.ok(start.includes('.mobaxterm-mcp-tasks/t123.pid'));
  assert.ok(start.includes('.mobaxterm-mcp-tasks/t123.out'));
  assert.ok(start.includes('.mobaxterm-mcp-tasks/t123.err'));

  const status = buildStatusCommand('t123');
  assert.ok(status.includes('STATUS=running'));
  assert.ok(status.includes('STATUS=finished'));
  assert.ok(status.includes('STATUS=notfound'));
  assert.ok(status.includes('OUTBYTES'));
  assert.ok(status.includes('ERRBYTES'));

  assert.ok(buildOutputCommand('t1', 4096).includes('tail -c 4096'));
  assert.ok(buildOutputCommand('t1', 4096, 'err').includes('t1.err'));
  assert.ok(buildKillCommand('t1').includes('KILLED='));
  assert.ok(buildListCommand().includes('.pid'));
});

test('后台任务输出解析：status/list/kill', () => {
  const running = parseStatus('STATUS=running\n  00:03:12 Ss\nOUTBYTES=1024\nERRBYTES=0');
  assert.equal(running.状态, '运行中');
  assert.equal(running.运行时长, '00:03:12');
  assert.equal(running.输出字节, 1024);

  const finished = parseStatus('STATUS=finished\nOUTBYTES=5\nERRBYTES=9');
  assert.equal(finished.状态, '已结束');
  assert.equal(finished.错误字节, 9);

  const missing = parseStatus('STATUS=notfound\nOUTBYTES=0\nERRBYTES=0');
  assert.equal(missing.状态, '任务不存在');

  const list = parseList('t1 running 100\nt2 finished 0');
  assert.equal(list.length, 2);
  assert.deepEqual(list[0], { 任务Id: 't1', 状态: '运行中', 输出字节: 100 });
  assert.deepEqual(parseKill('KILLED=force'), { 已终止: 'force' });
  assert.deepEqual(parseKill('KILLED=ok'), { 已终止: 'ok' });
});

test('审计日志：超过 5MB 自动滚动为 .1', () => {
  const file = tmpFile('audit-rotate.log');
  fs.rmSync(file, { force: true });
  fs.rmSync(`${file}.1`, { force: true });
  // 预置一个超过 5MB 的旧日志
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'x'.repeat(5 * 1024 * 1024 + 100));
  const ok1 = appendAudit({ 工具: 'test', 决策: '已执行' }, { auditLogPath: file });
  assert.ok(ok1);
  assert.ok(!fs.existsSync(file) || fs.statSync(file).size < 5 * 1024 * 1024, '主文件已滚动变小');
  assert.ok(fs.existsSync(`${file}.1`), '旧日志滚动为 .1');
  const fresh = fs.readFileSync(file, 'utf8').trim().split('\n');
  assert.equal(fresh.length, 1, '滚动后新文件只含本次记录');
  assert.ok(JSON.parse(fresh[0]).工具 === 'test');
  fs.rmSync(file, { force: true });
  fs.rmSync(`${file}.1`, { force: true });
});

test('审计日志清理：pruneAudit 保留最近 keep 条并写清理记录', () => {
  const file = tmpFile('audit-prune.log');
  fs.rmSync(file, { force: true });
  for (let i = 0; i < 30; i++) appendAudit({ 工具: 'test', 序号: i, 决策: '已执行' }, { auditLogPath: file });
  const r = pruneAudit({ keep: 10 }, { auditLogPath: file });
  assert.equal(r.已删除, 20);
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 11, '10 条保留 + 1 条清理记录');
  assert.equal(lines[10].工具, 'audit_prune', '清理动作本身写入审计');
  assert.equal(lines[9].序号, 29, '保留的是最近的记录');

  // 数量不足时不修改
  const r2 = pruneAudit({ keep: 1000 }, { auditLogPath: file });
  assert.equal(r2.已删除, 0);
  fs.rmSync(file, { force: true });
});

test('SOCKS5 地址解析：IPv4 / 域名 / IPv6', () => {
  // IPv4：VER CMD RSV ATYP ADDR(4) PORT(2)
  const v4 = Buffer.from([5, 1, 0, 1, 10, 0, 0, 5, 0x1f, 0x90]);
  const p4 = parseSocks5Address(v4);
  assert.equal(p4.host, '10.0.0.5');
  assert.equal(p4.port, 8080);
  assert.equal(p4.length, 10);

  // 域名：ATYP=3 LEN DOMAIN PORT
  const domain = Buffer.concat([Buffer.from([5, 1, 0, 3, 8]), Buffer.from('mysql.db'), Buffer.from([0x1f, 0x91])]);
  const p3 = parseSocks5Address(domain);
  assert.equal(p3.host, 'mysql.db');
  assert.equal(p3.port, 8081);

  // IPv6：16 字节地址
  const v6 = Buffer.alloc(22);
  v6.set([5, 1, 0, 4]);
  v6.writeUInt16BE(0x2001, 4);
  v6.writeUInt16BE(0x0db8, 6);
  v6.writeUInt16BE(8082, 20);
  const p6 = parseSocks5Address(v6);
  assert.ok(p6.host.startsWith('2001:'));
  assert.equal(p6.port, 8082);

  // 非法 ATYP 与截断包
  assert.equal(parseSocks5Address(Buffer.from([5, 1, 0, 9, 0, 0])), null);
  assert.equal(parseSocks5Address(Buffer.from([5, 1, 0, 1, 1, 2])), null);
});

test('pty：exec 传入 pty 配置且 stderr 通道不受影响', async () => {
  // 模拟 ssh2 client.exec，验证 options 透传（fake stream 不触发 close，用短超时结束）
  const { exec } = await import('../src/ssh.js');
  let captured = null;
  const fakeStream = {
    on: () => {}, stderr: { on: () => {} },
  };
  const fakeClient = {
    exec: (cmd, opts, cb) => { captured = opts; cb(null, fakeStream); },
  };
  await assert.rejects(
    exec(fakeClient, 'uptime', { pty: true, timeoutMs: 80 }),
    (e) => e.code === 'EXEC_TIMEOUT',
  );
  assert.ok(captured && captured.pty && captured.pty.term === 'xterm-256color', 'pty 配置已传给 ssh2');
  captured = undefined;
  await assert.rejects(
    exec(fakeClient, 'uptime', { timeoutMs: 80 }),
    (e) => e.code === 'EXEC_TIMEOUT',
  );
  assert.deepEqual(captured, {}, '非 pty 时传空对象（ssh2 在 opts 为 undefined 时会抛错）');
});

test('SOCKS5 动态转发：握手 → CONNECT → 双向数据转发（本地集成）', async () => {
  const net = await import('node:net');
  const { PassThrough } = await import('node:stream');
  const { createForwardManager } = await import('../src/forward.js');

  const seen = [];
  let streamRef = null;
  const fakeClient = new (await import('node:events')).EventEmitter();
  fakeClient.forwardOut = (srcIp, srcPort, dstHost, dstPort, cb) => {
    seen.push(`${dstHost}:${dstPort}`);
    const stream = new PassThrough();
    streamRef = stream;
    cb(null, stream);
    return stream;
  };
  const manager = createForwardManager({ connectFn: async () => fakeClient });
  const meta = await manager.start({
    direction: 'dynamic',
    session: { id: 's1', name: 's1', protocol: 'ssh' },
    config: {},
    localPort: 0,
  });
  const port = Number(meta.本地监听.split(':')[1]);

  const socket = net.connect({ port, host: '127.0.0.1' });
  const recv = () => new Promise((res, rej) => {
    const timer = setTimeout(() => rej(new Error('等待 SOCKS 数据超时')), 3000);
    socket.once('data', (d) => { clearTimeout(timer); res(d); });
  });

  // 1) 握手：客户端给出方法 0x00，服务端回 05 00
  socket.write(Buffer.from([5, 1, 0]));
  assert.deepEqual([...(await recv())], [5, 0]);

  // 2) CONNECT 10.0.0.5:9999，服务端回 05 00 00 01 0.0.0.0:0
  socket.write(Buffer.from([5, 1, 0, 1, 10, 0, 0, 5, 0x27, 0x0f]));
  const reply = await recv();
  assert.equal(reply[0], 5);
  assert.equal(reply[1], 0, 'CONNECT 成功');
  assert.equal(seen[0], '10.0.0.5:9999', '目标地址经 forwardOut 出站');

  // 3) 双向转发：client → 远端，远端 → client
  //    注意：PassThrough 全双工回环会把写入的数据原样回显，
  //    因此 socket 侧可能收到 'ping'（回显）与 'pong' 合并的 chunk，
  //    这里收集数据直到出现 'pong' 为止。
  socket.write('ping');
  const toRemote = await once(streamRef, 'data');
  assert.equal(toRemote.toString(), 'ping');
  streamRef.write('pong');
  let fromRemote = Buffer.alloc(0);
  for (let i = 0; i < 20; i += 1) {
    fromRemote = Buffer.concat([fromRemote, await recv()]);
    if (fromRemote.toString().includes('pong')) break;
  }
  assert.ok(fromRemote.toString().includes('pong'), '远端数据已回传到客户端');

  const r2 = await manager.stop();
  assert.equal(r2.已停止, 1);
  socket.destroy();
});

test('SOCKS5 动态转发：forwardOut 失败回 REP=1 并关闭', async () => {
  const net = await import('node:net');
  const { createForwardManager } = await import('../src/forward.js');
  const fakeClient = new (await import('node:events')).EventEmitter();
  fakeClient.forwardOut = (_a, _b, _c, _d, cb) => process.nextTick(() => cb(new Error('no route')));
  const manager = createForwardManager({ connectFn: async () => fakeClient });
  const meta = await manager.start({ direction: 'dynamic', session: { id: 's2', name: 's2' }, config: {}, localPort: 0 });
  const port = Number(meta.本地监听.split(':')[1]);
  const socket = net.connect({ port, host: '127.0.0.1' });
  const recv = () => new Promise((res, rej) => {
    const timer = setTimeout(() => rej(new Error('等待 SOCKS 数据超时')), 3000);
    socket.once('data', (d) => { clearTimeout(timer); res(d); });
  });
  socket.write(Buffer.from([5, 1, 0]));
  assert.deepEqual([...(await recv())], [5, 0]);
  socket.write(Buffer.from([5, 1, 0, 3, 3, ...Buffer.from('foo'), 0, 80]));
  const reply = await recv();
  assert.equal(reply[1], 1, '失败回 REP=1');
  await manager.stop();
  socket.destroy();
});
