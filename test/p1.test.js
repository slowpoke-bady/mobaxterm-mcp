import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { filterSessions } from '../src/sessions.js';
import { createPool } from '../src/pool.js';
import { createForwardManager } from '../src/forward.js';
import { upload, download, listRemote, authCandidates } from '../src/ssh.js';

const SESSIONS = [
  { id: '1', name: 'root', group: '虚拟机', host: '192.168.2.130', port: 22, username: 'root', protocol: 'ssh' },
  { id: '2', name: 'yjs', group: '虚拟机', host: '192.168.2.130', port: 22, username: 'yjs', protocol: 'ssh' },
  { id: '3', name: 'mysql-主库', group: '数据库', host: '10.2.10.191', port: 22, username: 'root', protocol: 'ssh' },
  { id: '4', name: 'win-desktop', group: '办公', host: '192.168.1.20', port: 3389, username: 'admin', protocol: 'rdp' },
];

test('会话筛选：分组/名称/主机/用户名/端口/协议及组合条件', () => {
  const ids = (f) => filterSessions(SESSIONS, f).map((s) => s.id);
  assert.deepEqual(ids({ group: '虚拟机' }), ['1', '2']);
  assert.deepEqual(ids({ query: 'MYSQL' }), ['3']);
  assert.deepEqual(ids({ host: '192.168.2' }), ['1', '2']);
  assert.deepEqual(ids({ username: 'yjs' }), ['2']);
  assert.deepEqual(ids({ port: 3389 }), ['4']);
  assert.deepEqual(ids({ protocol: 'RDP' }), ['4']);
  assert.deepEqual(ids({ group: '虚拟机', username: 'root' }), ['1']);
  assert.deepEqual(ids({ host: '192.168', port: 22 }), ['1', '2']);
  assert.deepEqual(ids({ host: '192.168', port: 3389 }), ['4']);
  assert.deepEqual(ids({ port: 65000 }), []);
  assert.deepEqual(ids({ port: '' }), ['1', '2', '3', '4']);
  assert.equal(filterSessions(SESSIONS, {}).length, 4);
});

function makeFakeClient() {
  const clients = [];
  const connectFn = async () => {
    const c = new EventEmitter();
    c.ended = false;
    c.end = () => { if (!c.ended) { c.ended = true; c.emit('close'); } };
    clients.push(c);
    return c;
  };
  return { clients, connectFn };
}

test('连接池：复用、LRU 淘汰、空闲回收、失效剔除', async () => {
  const { clients, connectFn } = makeFakeClient();
  let clock = 1000;
  const pool = createPool({ max: 2, idleMs: 100, connectFn, now: () => clock });
  const s = (id) => ({ id, host: `h-${id}`, port: 22, username: 'u' });

  const c1 = await pool.get(s('a'), {});
  const c1b = await pool.get(s('a'), {});
  assert.equal(c1, c1b);
  assert.equal(clients.length, 1);
  assert.equal(pool.stats().连接[0].复用次数, 1);

  clock += 10;
  await pool.get(s('b'), {});
  clock += 10;
  await pool.get(s('a'), {}); // a 变为最近使用，b 成为最旧
  clock += 10;
  await pool.get(s('c'), {}); // 超过上限 2 → 淘汰 b
  assert.equal(clients[1].ended, true, '最久未使用的连接应被淘汰');
  assert.equal(clients[0].ended, false);
  assert.equal(pool.stats().当前连接数, 2);

  // 空闲超过 idleMs 的连接被回收
  clock += 500;
  const closed = pool.sweep();
  assert.equal(closed, 2);
  assert.equal(pool.stats().当前连接数, 0);
  assert.equal(clients[0].ended, true);
  assert.equal(clients[2].ended, true);

  // 主动失效
  await pool.get(s('a'), {});
  assert.equal(pool.invalidate('a'), true);
  assert.equal(pool.invalidate('a'), false);
  assert.equal(pool.closeAll(), 0);
});

test('连接池：连接失败不缓存，被动 close 自动移除', async () => {
  let fail = true;
  const pool = createPool({ max: 2, connectFn: async () => { if (fail) throw new Error('boom'); return new EventEmitter(); } });
  await assert.rejects(() => pool.get({ id: 'x', host: 'h', port: 22 }, {}), /boom/);
  assert.equal(pool.stats().当前连接数, 0);
  fail = false;
  const c = await pool.get({ id: 'x', host: 'h', port: 22 }, {});
  assert.equal(pool.stats().当前连接数, 1);
  c.emit('close');
  assert.equal(pool.stats().当前连接数, 0);
});

test('认证候选：显式配置优先，会话密码随后，均带可读标签', () => {
  const session = { id: 's', host: 'h', port: 22, username: 'u' };
  const config = {
    auth: { password: 'pw', privateKeyPath: null, agentPath: null },
    sessionPasswords: { get: (sess) => (sess.id === 's' ? 'from-moba' : undefined) },
  };
  const list = authCandidates(config, session);
  assert.ok(list.length >= 2);
  assert.equal(list[0].label, '配置的密码');
  assert.equal(list[0].auth.password, 'pw');
  assert.equal(list[1].label, 'MobaXterm 保存的会话密码');
  assert.equal(list[1].auth.password, 'from-moba');
  for (const c of list) assert.ok(c.label && c.auth && typeof c.auth === 'object');
});

test('SFTP：目录递归上传会创建远程目录并逐个上传文件', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-up-'));
  try {
    fs.mkdirSync(path.join(root, 'src', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'a.txt'), 'A');
    fs.writeFileSync(path.join(root, 'src', 'sub', 'b.txt'), 'BB');
    const calls = { mkdir: [], put: [] };
    const sftp = {
      mkdir: (p, cb) => { calls.mkdir.push(p); cb(null); },
      stat: (p, cb) => cb(new Error('no such file')),
      fastPut: (local, remote, cb) => { calls.put.push([fs.readFileSync(local, 'utf8'), remote]); cb(null); },
      end: () => {},
    };
    const client = { sftp: (cb) => cb(null, sftp) };
    const r = await upload(client, {}, path.join(root, 'src'), '/remote/x', { localRoots: [root] });
    assert.equal(r.uploaded, true);
    assert.equal(r.directory, true);
    assert.equal(r.files, 2);
    assert.equal(r.bytes, 3);
    assert.equal(r.resume, true);
    assert.ok(calls.mkdir.includes('/remote'));
    assert.ok(calls.mkdir.includes('/remote/x'));
    assert.ok(calls.mkdir.includes('/remote/x/sub'));
    assert.deepEqual(
      calls.put.sort((a, b) => a[1].localeCompare(b[1])),
      [['A', '/remote/x/a.txt'], ['BB', '/remote/x/sub/b.txt']],
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('SFTP：目录递归下载与列出远程目录', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-down-'));
  try {
    const files = {
      '/rdir/b.txt': 'BB',
      '/rdir/sub/c.txt': 'CCC',
    };
    const sftp = {
      stat: (p, cb) => p === '/rdir'
        ? cb(null, { isDirectory: () => true, isFile: () => false, size: 0 })
        : (files[p] != null ? cb(null, { isDirectory: () => false, isFile: () => true, size: files[p].length }) : cb(new Error('no such file'))),
      readdir: (p, cb) => {
        if (p === '/rdir') {
          cb(null, [
            { filename: 'b.txt', attrs: { isFile: () => true, isDirectory: () => false, size: 2 } },
            { filename: '.', attrs: { isFile: () => true, isDirectory: () => false, size: 0 } },
            { filename: 'sub', attrs: { isFile: () => false, isDirectory: () => true, size: 0 } },
          ]);
        } else if (p === '/rdir/sub') {
          cb(null, [{ filename: 'c.txt', attrs: { isFile: () => true, isDirectory: () => false, size: 3 } }]);
        } else {
          cb(new Error('no such dir'));
        }
      },
      fastGet: (remote, local, cb) => { fs.writeFileSync(local, files[remote]); cb(null); },
      end: () => {},
    };
    const client = { sftp: (cb) => cb(null, sftp) };
    const r = await download(client, {}, '/rdir', path.join(root, 'out'), { localRoots: [root] });
    assert.equal(r.downloaded, true);
    assert.equal(r.directory, true);
    assert.equal(r.files, 2);
    assert.equal(r.bytes, 5);
    assert.equal(r.resume, true);
    assert.equal(fs.readFileSync(path.join(root, 'out', 'b.txt'), 'utf8'), 'BB');
    assert.equal(fs.readFileSync(path.join(root, 'out', 'sub', 'c.txt'), 'utf8'), 'CCC');

    const listed = await listRemote(client, '/rdir', 1);
    assert.equal(listed.条目数, 2);
    assert.equal(listed.已截断, true);
    assert.equal(listed.条目[0].名称, 'sub');
    assert.equal(listed.条目[0].类型, '目录');
    const full = await listRemote(client, '/rdir', 10);
    assert.equal(full.已截断, false);
    assert.equal(full.条目.length, 2);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('端口转发：本地监听经 SSH 通道转发到远端并回显，可停止', async () => {
  const echo = net.createServer((s) => s.pipe(s));
  await new Promise((resolve) => echo.listen(0, '127.0.0.1', resolve));
  const echoPort = echo.address().port;
  const fakeConnect = async () => ({
    forwardOut: (_ip, _port, host, port, cb) => {
      const s = net.connect(port, host);
      s.once('connect', () => cb(null, s));
      s.once('error', (e) => cb(e));
    },
    end: () => {},
  });
  const fm = createForwardManager({ connectFn: fakeConnect });
  try {
    const meta = await fm.start({ session: { id: 's1', name: '测试机' }, config: {}, localPort: 0, remoteHost: '127.0.0.1', remotePort: echoPort });
    assert.ok(meta.id.startsWith('f'));
    assert.ok(meta.本地端口 > 0);
    assert.equal(fm.size(), 1);
    assert.equal(fm.list()[0].远端目标, `127.0.0.1:${echoPort}`);

    const reply = await new Promise((resolve, reject) => {
      const sock = net.connect(meta.本地端口, '127.0.0.1', () => sock.write('ping-隧道'));
      let buf = '';
      sock.on('data', (d) => {
        buf += d.toString('utf8');
        if (buf.includes('ping-隧道')) { sock.end(); resolve(buf); }
      });
      sock.on('error', reject);
    });
    assert.equal(reply, 'ping-隧道');

    await assert.rejects(() => fm.start({ session: { id: 's1', name: '测试机' }, config: {}, remoteHost: '10.0.0.1', remotePort: 99999 }), /远端端口/);
    await assert.rejects(() => fm.start({ session: { id: 's1', name: '测试机' }, config: {}, localHost: '0.0.0.0', remotePort: 80 }), /本地监听地址/);

    const stopped = await fm.stop(meta.id);
    assert.deepEqual(stopped, { 已停止: 1, 剩余: 0 });
    assert.equal(fm.size(), 0);
  } finally {
    await fm.stop();
    await new Promise((resolve) => echo.close(resolve));
  }
});
