import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDialogCommand, showNativeConfirm } from '../src/popup.js';

test('本机弹窗命令构造：三平台命令与文本编码', () => {
  const msg = '命令：rm -rf /tmp/a "带引号" \n第二行';
  const title = 'mobaxterm-mcp 授权确认';

  const win = buildDialogCommand('win32', { message: msg, title });
  assert.equal(win.command, 'powershell.exe');
  assert.ok(win.args.includes('-STA'));
  const script = win.args[win.args.length - 1];
  const b64 = Buffer.from(msg, 'utf8').toString('base64');
  assert.ok(script.includes(b64), 'Windows 弹窗文本应按 base64 传入，避免转义/注入');
  assert.ok(!script.includes('带引号'), '原始文本不应直接拼进 PowerShell 脚本');

  const mac = buildDialogCommand('darwin', { message: msg, title });
  assert.equal(mac.command, 'osascript');
  assert.ok(mac.args.includes(msg), 'macOS 文本应作为 argv 传入');
  assert.equal(mac.approveOutput, '允许');

  const linux = buildDialogCommand('linux', { message: msg, title });
  assert.equal(linux.command, 'zenity');
  assert.deepEqual(linux.args.slice(0, 2), ['--question', '--title']);
  assert.ok(linux.args.includes(msg));
});

test('本机弹窗结果解析：同意 / 拒绝 / 超时 / 不可用 / 被环境变量关闭', async () => {
  const paths = [];
  const fakeRun = (err, stdout) => (command, args, opts, cb) => {
    paths.push({ command, args, opts });
    cb(err, stdout || '');
    return { on() {} };
  };
  const base = { message: '测试', title: '标题', timeoutMs: 5000 };

  assert.deepEqual(await showNativeConfirm({ ...base, platform: 'win32', run: fakeRun(null, '') }), { result: 'approve' });
  assert.deepEqual(await showNativeConfirm({ ...base, platform: 'win32', run: fakeRun({ code: 1 }) }), { result: 'deny' });
  assert.deepEqual(await showNativeConfirm({ ...base, platform: 'darwin', run: fakeRun(null, '允许\n') }), { result: 'approve' });
  assert.deepEqual(await showNativeConfirm({ ...base, platform: 'darwin', run: fakeRun(null, '拒绝\n') }), { result: 'deny' });
  assert.deepEqual(await showNativeConfirm({ ...base, platform: 'linux', run: fakeRun({ code: 1 }) }), { result: 'deny' });
  assert.deepEqual(await showNativeConfirm({ ...base, platform: 'linux', run: fakeRun({ killed: true }) }), { result: 'timeout' });
  const noProg = await showNativeConfirm({ ...base, platform: 'linux', run: fakeRun({ code: 'ENOENT' }) });
  assert.equal(noProg.result, 'unavailable');
  assert.ok(noProg.reason.includes('zenity'));

  // 环境变量关闭时不执行任何命令
  const prev = process.env.MOBAXTERM_NATIVE_DIALOG;
  process.env.MOBAXTERM_NATIVE_DIALOG = 'off';
  try {
    const before = paths.length;
    const r = await showNativeConfirm({ ...base, platform: 'win32', run: fakeRun(null, '') });
    assert.equal(r.result, 'unavailable');
    assert.equal(paths.length, before, '关闭时不应启动弹窗进程');
  } finally {
    if (prev === undefined) delete process.env.MOBAXTERM_NATIVE_DIALOG;
    else process.env.MOBAXTERM_NATIVE_DIALOG = prev;
  }
});
