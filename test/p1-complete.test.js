import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter, once } from 'node:events';
import { Writable, Readable } from 'node:stream';
import { parseForwards } from '../src/sessions.js';
import { upload, download } from '../src/ssh.js';
import { createForwardManager } from '../src/forward.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'moba-p1c-'));

test('解析 [PortForwarding] 段：本地/远程规则与会话匹配信息', () => {
  const ini = [
    '[Misc]',
    'foo=bar',
    '[PortForwarding]',
    '0000.楼宇经济-xxljob=本地;root@47.94.213.247:22;172.30.88.161:8886;8886;0;未选择 SSH 密钥;;未选择代理;0',
    '0001.内网数据库=远程;root@47.94.213.247:22;127.0.0.1:3306;3306;0;未选择 SSH 密钥;;未选择代理;0',
    '',
  ].join('\r\n');
  const list = parseForwards(ini);
  assert.equal(list.length, 2);
  assert.equal(list[0].name, '楼宇经济-xxljob');
  assert.equal(list[0].direction, 'local');
  assert.equal(list[0].sshHost, '47.94.213.247');
  assert.equal(list[0].sshPort, 22);
  assert.equal(list[0].sshUsername, 'root');
  assert.equal(list[0].remoteHost, '172.30.88.161');
  assert.equal(list[0].remotePort, 8886);
  assert.equal(list[0].localPort, 8886);
  assert.ok(list[0].id.startsWith('pf-'));
  assert.equal(list[1].name, '内网数据库');
  assert.equal(list[1].direction, 'remote');
  assert.equal(list[1].remotePort, 3306);
});

test('SFTP 扩展名白名单：不在列表内拒绝上传/下载，允许的放行', async () => {
  const root = tmp();
  try {
    fs.writeFileSync(path.join(root, 'ok.txt'), 'hi');
    fs.writeFileSync(path.join(root, 'bad.exe'), 'MZ');
    const sftp = {
      stat: (p, cb) => cb(new Error('no such file')),
      fastPut: (_l, _r, cb) => cb(null),
      fastGet: (_r, _l, cb) => cb(null),
      end: () => {},
    };
    const client = { sftp: (cb) => cb(null, sftp) };
    const cfg = { localRoots: [root], localExtensions: ['.txt'] };
    const ok = await upload(client, {}, path.join(root, 'ok.txt'), '/r/ok.txt', cfg);
    assert.equal(ok.uploaded, true);
    await assert.rejects(
      upload(client, {}, path.join(root, 'bad.exe'), '/r/bad.exe', cfg),
      /扩展名不在允许列表内/,
    );
    await assert.rejects(
      download(client, {}, '/r/bad.exe', path.join(root, 'bad.exe'), cfg),
      /扩展名不在允许列表内/,
    );
    await assert.rejects(
      upload(client, {}, path.join(root, 'ok.txt'), '/r/ok.txt', { localRoots: [root], localExtensions: ['.log'] }),
      /扩展名不在允许列表内/,
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('SFTP 断点续传：上传从远端已有长度追加，不重传已完成部分', async () => {
  const root = tmp();
  try {
    const local = path.join(root, 'data.bin');
    fs.writeFileSync(local, 'HELLO');
    let appended = '';
    let fastPutCalled = false;
    const sftp = {
      stat: (p, cb) => cb(null, { isFile: () => true, isDirectory: () => false, size: 2 }),
      fastPut: (_l, _r, cb) => { fastPutCalled = true; cb(null); },
      createWriteStream: (_remote, opts) => {
        assert.equal(opts.flags, 'a');
        return new Writable({
          write(chunk, _enc, done) { appended += chunk.toString('utf8'); done(); },
        });
      },
      end: () => {},
    };
    const client = { sftp: (cb) => cb(null, sftp) };
    const r = await upload(client, {}, local, '/r/data.bin', { localRoots: [root] });
    assert.equal(fastPutCalled, false);
    assert.equal(appended, 'LLO');
    assert.equal(r.resumed, true);
    assert.equal(r.bytes, 3);
    assert.equal(r.offset, 2);

    // 远端已完整：跳过
    const sftpFull = {
      stat: (p, cb) => cb(null, { isFile: () => true, isDirectory: () => false, size: 5 }),
      fastPut: () => { throw new Error('不应重传'); },
      end: () => {},
    };
    const r2 = await upload({ sftp: (cb) => cb(null, sftpFull) }, {}, local, '/r/data.bin', { localRoots: [root] });
    assert.equal(r2.skipped, true);
    assert.equal(r2.bytes, 0);

    // resume=false 时强制全量上传
    let fastPut2 = false;
    const sftpNoResume = {
      stat: () => { throw new Error('不应检查远端大小'); },
      fastPut: (_l, _r, cb) => { fastPut2 = true; cb(null); },
      end: () => {},
    };
    const r3 = await upload({ sftp: (cb) => cb(null, sftpNoResume) }, {}, local, '/r/data.bin', { localRoots: [root], resume: false });
    assert.equal(fastPut2, true);
    assert.equal(r3.resumed, false);
    assert.equal(r3.bytes, 5);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('SFTP 断点续传：下载从本地已有长度追加，本地不完整时补全', async () => {
  const root = tmp();
  try {
    const local = path.join(root, 'data.bin');
    fs.writeFileSync(local, 'HE');
    let fastGetCalled = false;
    let startOffset = -1;
    const sftp = {
      stat: (p, cb) => cb(null, { isFile: () => true, isDirectory: () => false, size: 5 }),
      fastGet: (_r, _l, cb) => { fastGetCalled = true; cb(null); },
      createReadStream: (_remote, opts) => { startOffset = opts.start; return Readable.from([Buffer.from('LLO')]); },
      end: () => {},
    };
    const client = { sftp: (cb) => cb(null, sftp) };
    const r = await download(client, {}, '/r/data.bin', local, { localRoots: [root] });
    assert.equal(fastGetCalled, false);
    assert.equal(startOffset, 2);
    assert.equal(fs.readFileSync(local, 'utf8'), 'HELLO');
    assert.equal(r.resumed, true);
    assert.equal(r.bytes, 3);

    // 本地已完整：跳过
    const sftpSame = {
      stat: (p, cb) => cb(null, { isFile: () => true, isDirectory: () => false, size: 5 }),
      fastGet: () => { throw new Error('不应重下'); },
      end: () => {},
    };
    const r2 = await download({ sftp: (cb) => cb(null, sftpSame) }, {}, '/r/data.bin', local, { localRoots: [root] });
    assert.equal(r2.skipped, true);
    assert.equal(r2.bytes, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('端口转发：远程转发（-R）把远端监听流量转发回本地目标并可停止', async () => {
  const echo = net.createServer((s) => s.pipe(s));
  await new Promise((resolve) => echo.listen(0, '127.0.0.1', resolve));
  const echoPort = echo.address().port;

  // 模拟远端：用本地 net 服务模拟“远端监听”，收到连接后触发 ssh2 的 tcp connection 事件
  const fakeClient = new EventEmitter();
  let unforwarded = false;
  fakeClient.forwardIn = (host, port, cb) => cb(null, port);
  fakeClient.unforwardIn = (host, port, cb) => { unforwarded = true; cb(null); };
  fakeClient.end = () => {};
  const remotePort = 24680;
  const harness = net.createServer((sock) => {
    fakeClient.emit('tcp connection', { destPort: remotePort }, () => sock, () => sock.destroy());
  });
  await new Promise((resolve) => harness.listen(0, '127.0.0.1', resolve));
  const harnessPort = harness.address().port;

  const fm = createForwardManager({ connectFn: async () => fakeClient });
  try {
    const meta = await fm.start({
      direction: 'remote', session: { id: 's1', name: '跳板机' }, config: {},
      remoteBindHost: '127.0.0.1', remotePort, localHost: '127.0.0.1', localPort: echoPort,
    });
    assert.ok(meta.id.startsWith('r'));
    assert.equal(meta.方向, 'remote');
    assert.equal(meta.远端监听, `127.0.0.1:${remotePort}`);
    assert.equal(meta.本地目标, `127.0.0.1:${echoPort}`);

    const reply = await new Promise((resolve, reject) => {
      const sock = net.connect(harnessPort, '127.0.0.1', () => sock.write('ping-远程隧道'));
      sock.setEncoding('utf8');
      let data = '';
      sock.on('data', (d) => { data += d; if (data.includes('ping-远程隧道')) { sock.end(); resolve(data); } });
      sock.on('error', reject);
      setTimeout(() => reject(new Error('远程转发回显超时')), 4000);
    });
    assert.ok(reply.includes('ping-远程隧道'));

    const stopped = await fm.stop(meta.id);
    assert.equal(stopped.已停止, 1);
    assert.equal(unforwarded, true);
    assert.equal(fm.size(), 0);
  } finally {
    await new Promise((resolve) => harness.close(resolve));
    await new Promise((resolve) => echo.close(resolve));
  }
});
