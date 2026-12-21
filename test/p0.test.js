import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { classifyCommand } from '../src/safety.js';
import { appendAudit, tailAudit, sanitizeAuditText } from '../src/audit.js';
import { exec } from '../src/ssh.js';

test('白名单兜底：未列出的命令与未审查参数一律需要授权', () => {
  const confirms = [
    'tar -czf /tmp/a.tgz /etc',
    'unzip a.zip',
    'rsync -a a b',
    'ln -s a b',
    'useradd bob',
    'sort -o /tmp/out /etc/hosts',
    'sort --output=/tmp/out /etc/hosts',
    'uniq /etc/hosts /tmp/out',
    'tree -o /tmp/t.txt /tmp',
    'xxd -r /tmp/a.hex /tmp/b',
    'ifconfig eth0 up',
    'ifconfig eth0 10.0.0.2',
    'arp -d 192.168.1.1',
    'ethtool -s eth0 speed 100',
    'iwconfig wlan0 essid test',
    'swapon /swapfile',
    'ip addr add 10.0.0.2/24 dev eth0',
  ];
  for (const cmd of confirms) {
    const v = classifyCommand(cmd);
    assert.equal(v.level, 'confirm', `应需授权：${cmd} -> ${JSON.stringify(v)}`);
  }
});

test('审计型白名单：纯查询参数仍然直接放行', () => {
  const allows = [
    'sort /etc/hosts',
    'uniq -c /etc/hosts',
    'tree /tmp',
    'xxd /etc/hosts',
    'ifconfig',
    'ifconfig -a',
    'ifconfig eth0',
    'arp -a',
    'ethtool eth0',
    'swapon -s',
    'iwconfig',
    'iwconfig wlan0',
    'dpkg-query -l',
    'ip addr show eth0',
    "awk '{print $1}' /etc/hosts",
    "sed -n '1,5p' /etc/hosts",
  ];
  for (const cmd of allows) {
    const v = classifyCommand(cmd);
    assert.equal(v.level, 'allow', `应为只读放行：${cmd} -> ${JSON.stringify(v)}`);
  }
});

test('多行、heredoc、控制结构、未闭合引号一律降级为需授权', () => {
  const confirms = [
    'cat <<EOF\nhello\nEOF',
    "cat <<'EOF'\nhello\nEOF",
    'cat <<< hello',
    'ls\nrm /tmp/x',
    'printf "a\nb"',
    'echo $(hostname)',
    'eval "ls"',
    'source ~/.bashrc',
    'for f in *; do echo $f; done',
    'while true; do ls; done',
    'if [ -f /tmp/a ]; then ls; fi',
    'foo() { ls; }',
    "echo 'unclosed",
    'echo "unclosed',
    'ls; ls | cat <<< x',
  ];
  for (const cmd of confirms) {
    const v = classifyCommand(cmd);
    assert.equal(v.level, 'confirm', `应需授权：${JSON.stringify(cmd)} -> ${JSON.stringify(v)}`);
  }
});

test('危险命令优先级高于一切，仍永久拒绝', () => {
  assert.equal(classifyCommand('rm -rf / # 注释').level, 'deny');
  assert.equal(classifyCommand('ls && rm -rf /etc').level, 'deny');
  assert.equal(classifyCommand('sort -o /etc/passwd x').level, 'confirm');
});

test('审计日志：追加、读取、过滤与脱敏', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'moba-audit-'));
  const file = path.join(dir, 'audit.log');
  const config = { auditLogPath: file };
  try {
    assert.equal(appendAudit({ 工具: 'ssh_exec', 决策: '已执行', 命令: 'hostname' }, config), true);
    assert.equal(appendAudit({ 工具: 'ssh_exec', 决策: '拒绝', 命令: 'rm -rf /' }, config), true);
    assert.equal(appendAudit({ 工具: 'ssh_upload', 决策: '未授权-未执行' }, config), true);

    const all = tailAudit({ limit: 10 }, config);
    assert.equal(all.总条数, 3);
    assert.equal(all.记录.length, 3);
    assert.ok(all.记录[0].时间);
    assert.equal(all.记录[0].决策, '已执行');

    const denied = tailAudit({ limit: 10, decision: '拒绝' }, config);
    assert.equal(denied.记录.length, 1);
    assert.equal(denied.记录[0].命令, 'rm -rf /');

    const recent = tailAudit({ limit: 2 }, config);
    assert.equal(recent.记录.length, 2);
    assert.equal(recent.记录[0].决策, '拒绝');

    // 文件权限不对外开放（Windows 上忽略权限差异）
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(file).mode & 0o077, 0);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 不存在的日志文件返回空结果而不抛错
  const missing = tailAudit({ limit: 5 }, { auditLogPath: path.join(os.tmpdir(), `no-such-audit-${Date.now()}.log`) });
  assert.equal(missing.总条数, 0);
});

test('审计文本脱敏：密码参数与主机信息被遮蔽', () => {
  const masked = sanitizeAuditText('mysql -uroot -pSecret123 -h 10.1.2.3 --password=abc', (s) =>
    s.replace(/\b(\d+)\.(\d+)\.(\d+)\.(\d+)\b/g, '$1.$2.*.*'));
  assert.ok(!masked.includes('Secret123'), masked);
  assert.ok(!masked.includes('abc'), masked);
  assert.ok(masked.includes('10.1.*.*'), masked);
});

function fakeStream() {
  const s = new EventEmitter();
  s.stderr = new EventEmitter();
  s.signals = [];
  s.signal = (name) => { s.signals.push(name); };
  s.closed = false;
  s.close = () => { s.closed = true; s.emit('close', null, 'SIGKILL'); };
  return s;
}

test('exec：超过输出上限按字节截断，不产生乱码', async () => {
  const stream = fakeStream();
  const client = { exec: (cmd, opts, cb) => cb(null, stream) };
  const p = exec(client, 'x', { timeoutMs: 2000, maxOutputBytes: 4 });
  stream.emit('data', Buffer.from('中文内容', 'utf8')); // 12 字节
  stream.emit('close', 0, null);
  const r = await p;
  assert.equal(r.truncated, true);
  assert.equal(r.stdout, '中');
  assert.equal(r.exitCode, 0);
});

test('exec：超时中断并 kill 远端进程，返回 EXEC_TIMEOUT', async () => {
  const stream = fakeStream();
  const client = { exec: (cmd, opts, cb) => cb(null, stream) };
  await assert.rejects(
    () => exec(client, 'sleep 999', { timeoutMs: 30 }),
    (err) => err.code === 'EXEC_TIMEOUT' && /超时/.test(err.message) && Boolean(err.hint),
  );
  assert.deepEqual(stream.signals, ['KILL']);
  assert.equal(stream.closed, true);
});
