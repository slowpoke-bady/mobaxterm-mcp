import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDialogCommand, renderConfirmHtml, showBrowserConfirm, showNativeConfirm } from '../src/popup.js';

test('本机弹窗命令构造：macOS / Linux 保留系统对话框，Windows 不再使用 PowerShell', () => {
  const msg = '命令：rm -rf /tmp/a "带引号" \n第二行';
  const title = 'MobaXterm MCP 授权确认';

  assert.throws(() => buildDialogCommand('win32', { message: msg, title }), /不使用 PowerShell/);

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
    const r = await showNativeConfirm({ ...base, platform: 'win32' });
    assert.equal(r.result, 'unavailable');
    assert.equal(paths.length, before, '关闭时不应启动弹窗进程');
  } finally {
    if (prev === undefined) delete process.env.MOBAXTERM_NATIVE_DIALOG;
    else process.env.MOBAXTERM_NATIVE_DIALOG = prev;
  }
});

test('Windows 弹窗 HTML：结构化展示、深浅色自动适配、默认未勾选与转义', () => {
  const html = renderConfirmHtml({
    title: 'MobaXterm MCP 授权确认',
    action: '会话「（海学）10.2.10.96」上传文件',
    purpose: '通过 SFTP 把本机文件内容写入到远程路径 /data/application/hxsys/magic.sh（若远端已存在同名文件会被覆盖）\n本机文件：2.1 KB，类型：Shell 脚本\n内容节选：\n  # 确保日志目录存在\n  kill -9 $id\n  nohup java -jar -Dhxsys=magic-start ...',
    detail: '本地：D:\\Code\\Hollysmart\\haixue\\backsys\\tmp-magic-fix\\magic.sh\n远程：/data/application/hxsys/magic.sh',
    timeoutMs: 60000,
  });

  // 跟随系统深浅色
  assert.ok(html.includes('@media (prefers-color-scheme: dark)'));
  assert.ok(html.includes('name="color-scheme" content="light dark"'));

  // 任务栏图标与名称：内联 SVG favicon + 应用名
  assert.ok(html.includes('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'));
  assert.ok(html.includes('<meta name="application-name" content="MobaXterm MCP">'));
  assert.ok(html.includes('<title>MobaXterm MCP 授权确认</title>'));

  // 卡片铺满窗口内容区（无外边距、无圆角）
  assert.ok(html.includes('min-height: 100vh; background: var(--card);'));
  assert.ok(html.includes('margin-top: auto; padding-top: 12px;'));

  // 结构化区块
  assert.ok(html.includes('<h1>上传文件</h1>'));
  assert.ok(html.includes('会话 <b>（海学）10.2.10.96</b>'));
  assert.ok(html.includes('写入操作'));
  assert.ok(html.includes('本机文件 <b>2.1 KB，类型：Shell 脚本</b>'));
  assert.ok(html.includes('<span class="c"># 确保日志目录存在</span>'));
  assert.ok(html.includes('D:\\Code\\Hollysmart\\haixue\\backsys\\tmp-magic-fix\\magic.sh'));
  assert.ok(html.includes('/data/application/hxsys/magic.sh'));

  // 默认未勾选，授权按钮禁用；Esc 拒绝 / Enter 授权脚本存在
  assert.ok(html.includes('<input type="checkbox" id="ack">'));
  assert.ok(html.includes('id="approve" disabled'));
  assert.ok(html.includes("e.key === 'Escape'"));
  assert.ok(html.includes("e.key === 'Enter'"));
  assert.ok(html.includes('60 秒后自动拒绝'));

  // 命令执行场景与 HTML 转义（防注入）
  const cmdHtml = renderConfirmHtml({
    action: '会话「<b>测试</b>」执行命令（后台运行，MCP 会话结束后仍会继续）',
    purpose: '启动 Java 程序：app.jar',
    detail: '命令：<script>alert(1)</script>\n原因：包含后台执行 &',
  });
  assert.ok(cmdHtml.includes('<h1>执行命令</h1>'));
  assert.ok(cmdHtml.includes('后台运行，MCP 会话结束后仍会继续'));
  assert.ok(cmdHtml.includes('需确认执行 · 包含后台执行 &amp;'));
  assert.ok(cmdHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(!cmdHtml.includes('<script>alert(1)</script>'));
  assert.ok(!cmdHtml.includes('<b>测试</b>'));
});

test('Windows 浏览器弹窗：本地服务返回页面并接收授权/拒绝决定', async () => {
  const data = {
    title: 'MobaXterm MCP 授权确认',
    action: '会话「（海学）10.2.10.96」上传文件',
    purpose: '通过 SFTP 把本机文件内容写入到远程路径 /data/application/hxsys/magic.sh\n本机文件：2.1 KB，类型：Shell 脚本',
    detail: '本地：D:\\a\\magic.sh\n远程：/data/application/hxsys/magic.sh',
    timeoutMs: 5000,
  };

  // 1) 模拟浏览器：GET 页面 → 校验 → POST approve
  let pageHtml = '';
  const approveRes = await showBrowserConfirm({
    ...data,
    browser: { command: 'mock', app: true },
    launchBrowser: async (url) => {
      const u = new URL(url);
      const token = u.searchParams.get('t');
      const first = await fetch(url);
      assert.equal(first.status, 200);
      pageHtml = await first.text();
      // 错误 token 必须 403
      const bad = await fetch(`http://127.0.0.1:${u.port}/?t=wrong`);
      assert.equal(bad.status, 403);
      // 非法 decision 必须 400
      const badPost = await fetch(`http://127.0.0.1:${u.port}/decision?t=${token}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"decision":"hack"}',
      });
      assert.equal(badPost.status, 400);
      const res = await fetch(`http://127.0.0.1:${u.port}/decision?t=${token}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ decision: 'approve' }),
      });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      return null;
    },
  });
  assert.deepEqual(approveRes, { result: 'approve' });
  assert.ok(pageHtml.includes('prefers-color-scheme: dark'));
  assert.ok(pageHtml.includes('/data/application/hxsys/magic.sh'));

  // 2) 拒绝
  const denyRes = await showBrowserConfirm({
    ...data,
    browser: { command: 'mock', app: true },
    launchBrowser: async (url) => {
      const u = new URL(url);
      const token = u.searchParams.get('t');
      const res = await fetch(`http://127.0.0.1:${u.port}/decision?t=${token}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ decision: 'deny' }),
      });
      assert.equal(res.status, 200);
      return null;
    },
  });
  assert.deepEqual(denyRes, { result: 'deny' });

  // 3) 浏览器启动失败 → unavailable
  const failRes = await showBrowserConfirm({
    ...data,
    browser: { command: 'mock', app: true },
    launchBrowser: async () => { throw new Error('模拟启动失败'); },
  });
  assert.equal(failRes.result, 'unavailable');
  assert.match(failRes.reason, /无法打开浏览器弹窗/);
});