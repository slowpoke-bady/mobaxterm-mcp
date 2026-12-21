// 本机系统弹窗授权：当 MCP 客户端不弹授权窗口（不支持 elicitation，或声明支持却立即返回取消）时，
// 由服务进程在本机桌面弹出确认窗口，用户点「授权执行」才执行。
// Windows：启动本地临时 HTTP 页面 + Edge/Chrome 的 --app 独立窗口，不使用 PowerShell，
//          外观完全可定制，并通过 prefers-color-scheme 自动跟随系统浅色/深色模式。
// macOS / Linux：沿用系统自带对话框（osascript / zenity）。
// 无法弹窗（无桌面环境、程序缺失、被环境变量关闭）时返回 unavailable，由调用方回退对话授权。
import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const OFF_RE = /^(0|off|false|no)$/i;
const isDisabled = () => OFF_RE.test(String(process.env.MOBAXTERM_NATIVE_DIALOG || '').trim());
const DEFAULT_TIMEOUT_MS = 60000;

function encodeText(text) {
  return Buffer.from(String(text), 'utf8').toString('base64');
}

// 构造本机弹窗命令（纯函数，便于单元测试）。文本通过 base64 或参数数组传递，避免命令注入与转义问题。
// Windows 已改用浏览器 HTML 弹窗（showBrowserConfirm），不再生成 PowerShell 命令。
export function buildDialogCommand(platform, { message, title }) {
  if (platform === 'win32') {
    throw new Error('Windows 弹窗已改用本地 HTML 窗口（不使用 PowerShell）');
  }
  if (platform === 'darwin') {
    const script = 'on run argv\n display dialog (item 1 of argv) buttons {"拒绝", "允许"} default button "拒绝" cancel button "拒绝" with title (item 2 of argv) with icon caution\n return button returned of result\nend run';
    return {
      command: 'osascript',
      args: ['-e', script, String(message), String(title)],
      approveOutput: '允许',
    };
  }
  return {
    command: 'zenity',
    args: ['--question', '--title', String(title), '--text', String(message), '--ok-label', '允许', '--cancel-label', '拒绝', '--default-cancel'],
    approveExitCode: 0,
  };
}

// ---------- 文本解析：把 action / purpose / detail 拆成弹窗卡片的结构化区块 ----------

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

// action 形如：会话「（海学）10.2.10.96」上传文件 / 2 个会话批量执行命令 / 会话「x」执行命令（后台运行…）
function parseAction(action) {
  const text = String(action || '').trim();
  let m = text.match(/^(?:会话)?「(.+?)」\s*(.+)$/);
  if (m) {
    let operation = m[2].trim();
    let note = '';
    const n = operation.match(/^(.+?)（(.+)）$/);
    if (n) { operation = n[1].trim(); note = n[2].trim(); }
    return { session: m[1], operation, note, raw: text };
  }
  m = text.match(/^(\d+)\s*个会话\s*(.+)$/);
  if (m) return { session: `${m[1]} 个会话`, operation: m[2].trim(), note: '', raw: text };
  return { session: '', operation: text || '需要授权执行此操作', note: '', raw: text };
}

// explainUpload 的输出是多行文本：首行是用途描述，随后有「本机文件：…」「内容节选：」等
function parsePurpose(purpose) {
  const lines = String(purpose || '').split(/\r?\n/);
  const desc = [];
  const notes = [];
  const code = [];
  let fileMeta = '';
  let inCode = false;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) { if (inCode) code.push(''); continue; }
    if (/^本机文件[：:]/.test(trimmed)) { fileMeta = trimmed.replace(/^本机文件[：:]/, '').trim(); continue; }
    if (/^本机目录[：:]/.test(trimmed)) { fileMeta = `目录 ${trimmed.replace(/^本机目录[：:]/, '').trim()}`; continue; }
    if (/^内容节选/.test(trimmed)) { inCode = true; continue; }
    if (inCode) {
      if (/^\s/.test(raw)) { code.push(raw.replace(/^[ \t]{1,6}/, '')); continue; }
      inCode = false;
    }
    if (!desc.length) desc.push(trimmed);
    else notes.push(trimmed);
  }
  return { description: desc.join(' '), fileMeta, notes, code: code.filter((l, i, arr) => !(l === '' && i === arr.length - 1)) };
}

// detail 由调用方按「键：值」逐行拼出：命令 / 本地 / 远程 / 目标 / 原因 / 转发地址等
function parseDetail(detail) {
  const lines = String(detail || '').split(/\r?\n/);
  const command = [];
  const paths = [];
  const kvs = [];
  const plain = [];
  const reasons = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const m = line.match(/^([^：:]{1,12})：(.+)$/);
    if (m) {
      const [, k, v] = m;
      if (k === '命令') { command.push(v); continue; }
      if (k === '原因') { reasons.push(v); continue; }
      if (k === '本地' || k === '远程') { paths.push({ k, v }); continue; }
      kvs.push({ k, v });
      continue;
    }
    plain.push(line);
  }
  return { command, paths, kvs, plain, reasons };
}

function classifyRisk(action, purpose, detail, message) {
  const act = String(action || '');
  if (/上传/.test(act)) return { badge: '写入操作', strip: '远端已存在同名文件时会被覆盖' };
  if (/执行命令|批量执行/.test(act)) {
    const m = String(detail || '').match(/原因：([^\n]+)/);
    const reason = m ? m[1] : '';
    return { badge: '执行命令', strip: reason ? `需确认执行 · ${reason}` : '需确认执行 · 请核对下方命令内容' };
  }
  if (/端口转发/.test(act)) return { badge: '网络隧道', strip: '建立端口转发 · 请确认监听地址与转发目标' };
  if (/终止/.test(act)) return { badge: '终止进程', strip: '将向远端进程发送结束信号' };
  if (!act && /SFTP|写入|覆盖/.test(`${purpose || ''}${message || ''}`)) {
    return { badge: '写入操作', strip: '改动远程文件 · 请核对以下内容' };
  }
  return { badge: '需要授权', strip: '改动操作 · 请核对以下内容' };
}

// ---------- 弹窗页面（HTML/CSS/JS 内联，便于 SEA 单文件打包，不依赖外部资源） ----------

// 任务栏 / 窗口图标：蓝底圆角方块 + 白色终端提示符 >_（与弹窗内 logo 视觉统一）
const APP_NAME = 'MobaXterm MCP';
const FAVICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0a84ff"/><stop offset="1" stop-color="#0067c0"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g)"/><path d="M14 22l14 10-14 10M32 44h18" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const FAVICON_HREF = `data:image/svg+xml;base64,${Buffer.from(FAVICON_SVG).toString('base64')}`;
const LOGO_SVG = '<svg width="13" height="13" viewBox="0 0 14 14" fill="none"><path d="M2 4l5 3.5L12 4M2.5 10.5h9" stroke="#fff" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const ICON_UPLOAD = '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 16V4M12 4l-4.5 4.5M12 4l4.5 4.5M4 16.5v1.8A1.7 1.7 0 005.7 20h12.6a1.7 1.7 0 001.7-1.7v-1.8" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const ICON_TERMINAL = '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><rect x="2.5" y="4" width="19" height="16" rx="2.5" stroke="currentColor" stroke-width="1.8"/><path d="M7 9.5l3.2 2.6L7 14.7M12.5 15h4.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const WARN_SVG = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none"><path d="M8 1.8l6.4 11.2H1.6L8 1.8z" fill="#f2c94c" stroke="#8a5a00" stroke-width="1"/><path d="M8 6v3.2M8 11.2v.2" stroke="#5c4500" stroke-width="1.4" stroke-linecap="round"/></svg>';
const CHECK_SVG = '<svg width="12" height="12" viewBox="0 0 12 12" fill="none"><path d="M2.2 6.3l2.4 2.4 5.2-5.4" stroke="#fff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>';

const CONFIRM_CSS = `
:root {
  color-scheme: light dark;
  --page-a:#f4f7fb; --page-b:#e3eaf3;
  --card:#ffffff; --border:#e6eaf0;
  --text:#1f2328; --muted:#57606a; --faint:#6e7781;
  --accent:#0067c0; --accent-soft:#e8f2ff;
  --primary:#0067c0; --primary-hover:#005a9e; --primary-shadow:rgba(0,103,192,.28);
  --logo-a:#0a84ff; --logo-b:#0067c0;
  --warn-bg:#fff4ce; --warn-border:#efd27a; --warn-text:#5c4500; --warn-strong:#8a5a00;
  --panel:#f6f8fa; --panel-border:#e1e4e8;
  --code-bg:#ffffff; --code-border:#e1e4e8;
  --pre-c:#1a7f37; --pre-cmd:#24292f;
  --check-border:#b6bec9;
  --ghost-border:#d0d7de; --ghost-hover:#f3f5f8;
  --focus-ring:#8ec5f5;
  --shadow:0 24px 60px rgba(31,45,70,.20), 0 0 0 1px rgba(31,45,70,.08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --page-a:#0d1117; --page-b:#0a0e13;
    --card:#161b22; --border:#2a3340;
    --text:#e6edf3; --muted:#9aa7b6; --faint:#8b98a9;
    --accent:#79c0ff; --accent-soft:#1b2a3a;
    --primary:#2f81f7; --primary-hover:#3b8ef3; --primary-shadow:rgba(47,129,247,.35);
    --logo-a:#3b8ef3; --logo-b:#2f81f7;
    --warn-bg:rgba(210,153,34,.14); --warn-border:rgba(210,153,34,.4);
    --warn-text:#e3b341; --warn-strong:#f0c254;
    --panel:#0f141b; --panel-border:#222b36;
    --code-bg:#0b1016; --code-border:#1e2733;
    --pre-c:#7ee787; --pre-cmd:#e6edf3;
    --check-border:#3a4656;
    --ghost-border:#303b49; --ghost-hover:#1d2530;
    --focus-ring:rgba(88,166,255,.55);
    --shadow:0 30px 80px rgba(0,0,0,.65), 0 0 0 1px rgba(88,166,255,.07);
  }
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; }
body {
  font-family: "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
  color: var(--text);
  background: var(--card);
  min-height: 100vh;
  padding: 0;
}
/* 卡片铺满整个窗口内容区：去掉外边距与圆角，让窗口边缘与卡片线条重合 */
.card {
  width: 100%; min-height: 100vh; background: var(--card);
  border: none; border-radius: 0; overflow: hidden; box-shadow: none;
  display: flex; flex-direction: column;
}
.bar {
  display: flex; align-items: center; justify-content: space-between;
  padding: 9px 16px; border-bottom: 1px solid var(--border);
  font-size: 12px; color: var(--muted);
}
.brand { display: flex; align-items: center; gap: 7px; font-weight: 600; color: var(--text); }
.logo {
  width: 18px; height: 18px; border-radius: 5px; flex: none;
  background: linear-gradient(135deg, var(--logo-a), var(--logo-b));
  display: grid; place-items: center;
}
.logo svg { width: 11px; height: 11px; }
.timer { font-size: 11px; color: var(--faint); }
.body { padding: 12px 16px 14px; flex: 1; display: flex; flex-direction: column; }
.grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.05fr); column-gap: 16px; align-items: start; }
.grid.single { grid-template-columns: minmax(0, 1fr); }
.col { min-width: 0; }
.hero { display: flex; align-items: center; gap: 11px; }
.icon {
  width: 38px; height: 38px; border-radius: 50%; flex: none;
  background: var(--accent-soft); color: var(--accent);
  display: grid; place-items: center;
}
.icon svg { width: 19px; height: 19px; }
h1 { font-size: 18px; font-weight: 650; letter-spacing: .2px; }
.session { margin-top: 2px; font-size: 12.5px; color: var(--muted); }
.session b { color: var(--accent); font-weight: 600; }
.opnote { margin-top: 2px; font-size: 11.5px; color: var(--warn-text); }
.warn {
  margin-top: 10px; display: flex; align-items: center; gap: 7px;
  background: var(--warn-bg); border: 1px solid var(--warn-border); border-radius: 7px;
  padding: 7px 10px; font-size: 12px; color: var(--warn-text); line-height: 1.45;
}
.warn svg { flex: none; width: 14px; height: 14px; }
.warn b { color: var(--warn-strong); font-weight: 700; }
.section-label { margin-top: 10px; font-size: 11px; font-weight: 700; letter-spacing: 1.5px; color: var(--faint); }
.col > .section-label:first-child { margin-top: 0; }
.panel {
  margin-top: 6px; background: var(--panel); border: 1px solid var(--panel-border);
  border-radius: 8px; padding: 10px 12px;
}
.panel .desc { font-size: 12.5px; line-height: 1.5; color: var(--text); }
.panel .filemeta {
  margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--panel-border);
  font-size: 11.5px; color: var(--muted);
}
.panel .filemeta b { color: var(--text); }
.panel .extra { margin-top: 6px; font-size: 12px; color: var(--muted); line-height: 1.5; }
pre {
  margin-top: 8px; background: var(--code-bg); border: 1px solid var(--code-border);
  border-radius: 7px; padding: 8px 10px; font-family: Consolas, "Cascadia Mono", monospace;
  font-size: 11.5px; line-height: 1.5; color: var(--text); white-space: pre-wrap; word-break: break-all;
}
pre .c { color: var(--pre-c); }
pre.cmd { margin-top: 0; color: var(--pre-cmd); font-weight: 600; }
.code-panel pre { margin-top: 0; }
.path-list, .extra-list { margin-top: 6px; display: grid; gap: 5px; font-size: 11.5px; }
.path-row, .kv { display: flex; gap: 8px; align-items: baseline; }
.path-row .k, .kv .k { width: 40px; flex: none; color: var(--faint); }
.path-row .v, .kv .v { color: var(--text); overflow-wrap: anywhere; }
.mono { font-family: Consolas, "Cascadia Mono", monospace; }
.plain { margin-top: 6px; font-size: 12px; color: var(--muted); line-height: 1.5; }
.footer {
  margin-top: auto; padding-top: 12px; display: flex; align-items: center; justify-content: space-between;
  gap: 10px; flex-wrap: wrap;
}
.check {
  display: flex; align-items: center; gap: 8px; font-size: 12.5px;
  color: var(--text); cursor: pointer; user-select: none; position: relative;
}
.check input { position: absolute; opacity: 0; width: 16px; height: 16px; cursor: pointer; }
.box {
  width: 16px; height: 16px; border-radius: 4px; flex: none;
  border: 1.5px solid var(--check-border); display: grid; place-items: center;
  transition: background .12s, border-color .12s;
}
.box svg { opacity: 0; width: 10px; height: 10px; }
.check input:checked + .box { background: var(--primary); border-color: var(--primary); }
.check input:checked + .box svg { opacity: 1; }
.check input:focus-visible + .box { box-shadow: 0 0 0 3px var(--focus-ring); }
.actions { display: flex; align-items: center; gap: 8px; margin-left: auto; }
.btn {
  height: 31px; padding: 0 12px; border-radius: 6px; font-size: 12.5px; font-weight: 600;
  display: inline-flex; align-items: center; gap: 6px; font-family: inherit;
  border: 1px solid transparent; cursor: pointer;
}
.btn kbd {
  font-family: Consolas, monospace; font-size: 10px; font-weight: 400; padding: 1px 4px;
  border-radius: 3px; border: 1px solid currentColor; opacity: .6;
}
.btn.ghost { background: transparent; color: var(--text); border-color: var(--ghost-border); }
.btn.ghost:hover { background: var(--ghost-hover); }
.btn.primary {
  background: var(--primary); color: #fff; border-color: var(--primary);
  box-shadow: 0 3px 9px var(--primary-shadow);
}
.btn.primary:hover { background: var(--primary-hover); }
.btn:disabled { opacity: .42; cursor: not-allowed; box-shadow: none; }
.btn:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
.status {
  position: fixed; inset: 0; display: none; align-items: center; justify-content: center;
  text-align: center; padding: 20px; background: rgba(10,14,20,.55); color: #fff;
  font-size: 15px; font-weight: 650; z-index: 10;
}
.status.show { display: flex; }
@media (max-width: 640px) {
  .grid { grid-template-columns: minmax(0, 1fr); }
  .col + .col { margin-top: 10px; }
}
@media (max-width: 440px) {
  .footer { flex-direction: column; align-items: stretch; }
  .actions { margin-left: 0; justify-content: flex-end; }
}
`;

const CONFIRM_SCRIPT = `
(function () {
  var box = document.getElementById('ack');
  var approve = document.getElementById('approve');
  var deny = document.getElementById('deny');
  var timerEl = document.getElementById('timer');
  var statusEl = document.getElementById('status');
  var total = parseInt(document.body.getAttribute('data-seconds'), 10) || 60;
  var done = false;
  function sync() { approve.disabled = !box.checked; }
  function decide(decision) {
    if (done) return;
    done = true;
    approve.disabled = true;
    deny.disabled = true;
    box.disabled = true;
    statusEl.textContent = decision === 'approve' ? '已授权，操作即将执行…' : '未授权，窗口即将关闭…';
    statusEl.classList.add('show');
    fetch('/decision' + location.search, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: decision })
    }).catch(function () {});
  }
  sync();
  box.addEventListener('change', sync);
  deny.addEventListener('click', function () { decide('deny'); });
  approve.addEventListener('click', function () { if (box.checked) decide('approve'); });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') { e.preventDefault(); decide('deny'); return; }
    if (e.key === 'Enter') {
      if (document.activeElement === deny || document.activeElement === approve) return;
      if (box.checked) { e.preventDefault(); decide('approve'); }
    }
  });
  var remaining = total;
  timerEl.textContent = remaining + ' 秒后自动拒绝';
  var iv = setInterval(function () {
    remaining -= 1;
    if (remaining <= 0) {
      clearInterval(iv);
      timerEl.textContent = '已超时';
      decide('cancel');
    } else {
      timerEl.textContent = remaining + ' 秒后自动拒绝';
    }
  }, 1000);
  window.addEventListener('pagehide', function () {
    if (done) return;
    try { navigator.sendBeacon('/decision' + location.search, JSON.stringify({ decision: 'cancel' })); } catch (e) {}
  });
  box.focus();
})();
`;

function renderCodeBlock(lines) {
  return lines.map((line) => {
    const safe = esc(line);
    return line.trim().startsWith('#') ? `<span class="c">${safe}</span>` : safe;
  }).join('\n');
}

// 生成 Windows 授权弹窗的完整 HTML。所有动态文本都经过 HTML 转义，避免命令内容注入页面。
export function renderConfirmHtml({
  title = 'MobaXterm MCP 授权确认',
  action = '',
  purpose = '',
  detail = '',
  message = '',
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const act = parseAction(action);
  let purposeView = parsePurpose(purpose);
  let detailView = parseDetail(detail);
  // 兼容只传 message 的旧调用：把整段文本当说明展示
  if (!action && !purpose && !detail && message) {
    detailView = parseDetail(message);
  }
  const risk = classifyRisk(action, purpose, detail, message);
  const seconds = Math.max(1, Math.round((Number(timeoutMs) || DEFAULT_TIMEOUT_MS) / 1000));
  const icon = /上传/.test(action || purpose || '') ? ICON_UPLOAD : ICON_TERMINAL;

  // 横向两栏布局：左栏放操作概览与用途描述，右栏放文件节选 / 命令 / 路径 / 详情
  const leftSections = [];
  const rightSections = [];

  const hasPurposeText = purposeView.description || purposeView.fileMeta || purposeView.notes.length;
  if (hasPurposeText) {
    const bits = [];
    if (purposeView.description) bits.push(`<p class="desc">${esc(purposeView.description)}</p>`);
    if (purposeView.fileMeta) bits.push(`<div class="filemeta">本机文件 <b>${esc(purposeView.fileMeta)}</b></div>`);
    for (const note of purposeView.notes) bits.push(`<p class="extra">${esc(note)}</p>`);
    leftSections.push(`<div class="section-label">用途</div><div class="panel">${bits.join('')}</div>`);
  }

  if (purposeView.code.length) {
    rightSections.push(`<div class="section-label">内容节选</div><div class="panel code-panel"><pre>${renderCodeBlock(purposeView.code)}</pre></div>`);
  }

  if (detailView.command.length) {
    rightSections.push(`<div class="section-label">命令</div><div class="panel code-panel"><pre class="cmd">${detailView.command.map(esc).join('\n')}</pre></div>`);
  }

  if (detailView.paths.length) {
    const rows = detailView.paths.map((p) => {
      const cls = (p.k === '本地' || p.k === '远程') ? 'v mono' : 'v';
      return `<div class="path-row"><span class="k">${esc(p.k)}</span><span class="${cls}">${esc(p.v)}</span></div>`;
    }).join('');
    rightSections.push(`<div class="section-label">路径</div><div class="path-list">${rows}</div>`);
  }

  if (detailView.kvs.length || detailView.plain.length) {
    const bits = [];
    if (detailView.plain.length) bits.push(`<p class="plain">${detailView.plain.map(esc).join(' ')}</p>`);
    if (detailView.kvs.length) {
      bits.push(`<div class="extra-list">${detailView.kvs.map((item) => (
        `<div class="kv"><span class="k">${esc(item.k)}</span><span class="v">${esc(item.v)}</span></div>`
      )).join('')}</div>`);
    }
    rightSections.push(`<div class="section-label">详情</div><div class="panel">${bits.join('')}</div>`);
  }

  const heroHtml = `      <div class="hero">
        <div class="icon">${icon}</div>
        <div>
          <h1>${esc(act.operation)}</h1>
          ${act.session ? `<div class="session">会话 <b>${esc(act.session)}</b></div>` : ''}
          ${act.note ? `<div class="opnote">${esc(act.note)}</div>` : ''}
        </div>
      </div>
      <div class="warn">${WARN_SVG}<span><b>${esc(risk.badge)}</b> · ${esc(risk.strip)}</span></div>`;

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="color-scheme" content="light dark">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="application-name" content="${APP_NAME}">
<meta name="apple-mobile-web-app-title" content="${APP_NAME}">
<link rel="icon" type="image/svg+xml" href="${FAVICON_HREF}">
<link rel="shortcut icon" href="${FAVICON_HREF}">
<title>${esc(title)}</title>
<style>${CONFIRM_CSS}</style>
</head>
<body data-seconds="${seconds}">
  <div class="card" id="card">
    <div class="bar">
      <div class="brand"><span class="logo">${LOGO_SVG}</span>${esc(title)}</div>
      <div class="timer" id="timer">${seconds} 秒后自动拒绝</div>
    </div>
    <div class="body">
      <div class="grid${rightSections.length ? '' : ' single'}">
        <div class="col">
${heroHtml}
${leftSections.length ? `          ${leftSections.join('\n          ')}` : ''}
        </div>
        ${rightSections.length ? `<div class="col">\n          ${rightSections.join('\n          ')}\n        </div>` : ''}
      </div>
      <div class="footer">
        <label class="check" for="ack">
          <input type="checkbox" id="ack">
          <span class="box">${CHECK_SVG}</span>
          <span>我已核对以上内容，授权执行</span>
        </label>
        <div class="actions">
          <button type="button" class="btn ghost" id="deny">取消 <kbd>Esc</kbd></button>
          <button type="button" class="btn primary" id="approve" disabled>授权执行 <kbd>Enter</kbd></button>
        </div>
      </div>
    </div>
  </div>
  <div id="status" class="status"></div>
  <script>${CONFIRM_SCRIPT}</script>
</body>
</html>`;
}

// ---------- Windows 浏览器弹窗：本地临时 HTTP 服务 + Edge/Chrome --app 窗口 ----------

// 查找可用的浏览器：优先环境变量 MOBAXTERM_BROWSER → Edge → Chrome → 系统默认浏览器（标签页打开）
export function findBrowser() {
  const envPath = String(process.env.MOBAXTERM_BROWSER || '').trim();
  if (envPath && fs.existsSync(envPath)) return { command: envPath, app: true };
  if (process.platform === 'win32') {
    const roots = [
      process.env['ProgramFiles(x86)'],
      process.env.ProgramFiles,
      process.env.LOCALAPPDATA,
    ].filter(Boolean);
    const candidates = [
      ['Microsoft', 'Edge', 'Application', 'msedge.exe'],
      ['Google', 'Chrome', 'Application', 'chrome.exe'],
    ];
    for (const root of roots) {
      for (const rel of candidates) {
        const exe = path.join(root, ...rel);
        if (fs.existsSync(exe)) return { command: exe, app: true };
      }
    }
    return { command: 'default', app: false };
  }
  return null;
}

// 横向弹窗窗口尺寸（宽 > 高；内容卡片铺满窗口，窗口外框即卡片边框）
const WINDOW_WIDTH = 760;
const WINDOW_HEIGHT = 380;

// 读取主屏工作区（扣除任务栏），用于把弹窗放到屏幕正中。
// 仅用隐藏的一次性系统查询获取坐标，不涉及 PowerShell 弹窗 UI；失败时返回 null，窗口交给系统默认摆放。
export function getScreenWorkArea() {
  if (process.platform !== 'win32') return null;
  try {
    const out = execFileSync('powershell.exe', [
      '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command',
      'Add-Type -AssemblyName System.Windows.Forms; $a=[System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea; "$($a.Width),$($a.Height)"',
    ], { timeout: 2500, windowsHide: true, encoding: 'utf8' }).trim();
    const m = out.match(/(\d+)\s*,\s*(\d+)/);
    if (m) {
      const width = Number(m[1]);
      const height = Number(m[2]);
      if (width > 0 && height > 0) return { width, height };
    }
  } catch { /* 忽略，回退系统默认定位 */ }
  return null;
}

function computeWindowPlacement() {
  const area = getScreenWorkArea();
  if (!area) return { width: WINDOW_WIDTH, height: WINDOW_HEIGHT, position: null };
  const width = Math.min(WINDOW_WIDTH, Math.max(480, area.width - 40));
  const height = Math.min(WINDOW_HEIGHT, Math.max(300, area.height - 40));
  const x = Math.max(0, Math.round((area.width - width) / 2));
  const y = Math.max(0, Math.round((area.height - height) / 2));
  return { width, height, position: `${x},${y}` };
}

// 启动浏览器窗口：Edge/Chrome 使用独立 --app 窗口 + 独立临时 user-data-dir，
// 不干扰用户日常浏览器窗口，结束时可以按进程树关闭。
function defaultLaunchBrowser(browser, url, profileDir) {
  return new Promise((resolve, reject) => {
    if (browser.app) {
      const placement = computeWindowPlacement();
      const args = [
        `--app=${url}`,
        `--user-data-dir=${profileDir}`,
        `--window-size=${placement.width},${placement.height}`,
      ];
      if (placement.position) args.push(`--window-position=${placement.position}`);
      args.push('--no-first-run', '--no-default-browser-check');
      const child = spawn(browser.command, args, { stdio: 'ignore' });
      let done = false;
      const finish = (fn, arg) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        fn(arg);
      };
      const timer = setTimeout(() => finish(resolve, child), 1500);
      child.once('spawn', () => finish(resolve, child));
      child.once('error', (err) => finish(reject, err));
      return;
    }
    // 没有 Edge/Chrome：退化为默认浏览器标签页（不额外弹 PowerShell；用户手动关闭标签页）
    try {
      const child = spawn('cmd.exe', ['/c', 'start', '', url], { stdio: 'ignore', windowsHide: true });
      child.once('error', (err) => reject(err));
      child.unref?.();
      resolve(child);
    } catch (err) {
      reject(err);
    }
  });
}

function killLaunch(child) {
  if (!child || typeof child.kill !== 'function' || !child.pid) return;
  try { child.kill(); } catch { /* 忽略 */ }
  if (process.platform === 'win32') {
    try {
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      killer.once('error', () => {});
      killer.unref?.();
    } catch { /* 忽略 */ }
  }
}

function removeProfileDir(profileDir) {
  try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 4, retryDelay: 120 }); } catch { /* 忽略残留 */ }
}

function sendText(res, status, text) {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(text);
}

// 弹出浏览器授权窗口并等待用户决定。返回 { result: 'approve' | 'deny' | 'timeout' | 'unavailable', reason? }。
// browser / launchBrowser 可注入，便于单元测试（不真的打开浏览器）。
export async function showBrowserConfirm({
  title = 'MobaXterm MCP 授权确认',
  action = '',
  purpose = '',
  detail = '',
  message = '',
  timeoutMs = Number(process.env.MOBAXTERM_DIALOG_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
  browser = undefined,
  launchBrowser = undefined,
} = {}) {
  const limit = Math.max(5000, Math.min(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 300000));
  const br = browser === undefined ? findBrowser() : browser;
  if (!br) return { result: 'unavailable', reason: '未找到可用浏览器（Edge / Chrome）' };

  const token = crypto.randomBytes(16).toString('hex');
  const html = renderConfirmHtml({ title, action, purpose, detail, message, timeoutMs: limit });
  let settled = false;
  let resolveDecision;
  const decisionPromise = new Promise((resolve) => { resolveDecision = resolve; });
  const settle = (value) => {
    if (settled) return;
    settled = true;
    resolveDecision(value);
  };

  let port = 0;
  const server = http.createServer((req, res) => {
    let reqUrl;
    try { reqUrl = new URL(req.url, `http://127.0.0.1:${port}`); } catch { sendText(res, 400, 'Bad Request'); return; }
    // 只接受本机回环 Host，防 DNS rebinding
    const host = String(req.headers.host || '');
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) { sendText(res, 403, 'Forbidden'); return; }
    if (reqUrl.searchParams.get('t') !== token) { sendText(res, 403, 'Forbidden'); return; }

    if (req.method === 'GET' && (reqUrl.pathname === '/' || reqUrl.pathname === '/index.html')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(html);
      return;
    }
    if (req.method === 'GET' && reqUrl.pathname === '/favicon.ico') {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === 'POST' && reqUrl.pathname === '/decision') {
      const origin = req.headers.origin;
      if (origin && origin !== `http://127.0.0.1:${port}`) { sendText(res, 403, 'Forbidden'); return; }
      let body = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => {
        body += chunk;
        if (body.length > 4096) req.destroy();
      });
      req.on('end', () => {
        let decision = '';
        try { decision = String(JSON.parse(body || '{}').decision || ''); } catch { /* 非法 JSON */ }
        if (!['approve', 'deny', 'cancel'].includes(decision)) { sendText(res, 400, 'Bad Request'); return; }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true }));
        settle(decision === 'approve' ? { result: 'approve' } : { result: 'deny' });
      });
      return;
    }
    sendText(res, 404, 'Not Found');
  });

  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
  } catch (err) {
    return { result: 'unavailable', reason: `无法启动本地授权页面服务：${err.message}` };
  }
  port = server.address().port;
  const url = `http://127.0.0.1:${port}/?t=${token}`;
  const profileDir = path.join(os.tmpdir(), `mobaxterm-mcp-popup-${token.slice(0, 10)}`);
  try { fs.mkdirSync(profileDir, { recursive: true }); } catch { /* 忽略 */ }

  const timer = setTimeout(() => settle({ result: 'timeout' }), limit);
  let child = null;
  try {
    const launcher = launchBrowser || ((target) => defaultLaunchBrowser(br, target, profileDir));
    child = await launcher(url, { browser: br, profileDir });
  } catch (err) {
    settle({ result: 'unavailable', reason: `无法打开浏览器弹窗：${err.message}` });
  }

  const outcome = await decisionPromise;
  clearTimeout(timer);
  // 给页面一点时间显示「已授权/未授权」反馈，再关闭窗口
  await new Promise((resolve) => setTimeout(resolve, 150));
  const closed = new Promise((resolve) => server.close(() => resolve()));
  server.closeAllConnections?.();
  await closed;
  killLaunch(child);
  removeProfileDir(profileDir);
  return outcome;
}

function buildDialogText({ action, purpose, detail }) {
  const blocks = [];
  if (action) blocks.push(action);
  if (purpose) blocks.push(`用途：${purpose}`);
  if (detail) blocks.push(detail);
  return blocks.length ? blocks.join('\n\n') : '是否授权执行此操作？';
}

// 弹出本机确认框。返回 { result: 'approve' | 'deny' | 'timeout' | 'unavailable', reason? }
export function showNativeConfirm({
  message,
  title = 'MobaXterm MCP 授权确认',
  action,
  purpose,
  detail,
  timeoutMs = Number(process.env.MOBAXTERM_DIALOG_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
  platform = process.platform,
  run = execFile,
  browser,
  launchBrowser,
} = {}) {
  if (isDisabled()) return Promise.resolve({ result: 'unavailable', reason: '已通过 MOBAXTERM_NATIVE_DIALOG 关闭本机弹窗' });
  // Windows：本地临时 HTTP 页面 + Edge/Chrome --app 独立窗口（不用 PowerShell）
  if (platform === 'win32') {
    return showBrowserConfirm({ title, action, purpose, detail, message, timeoutMs, browser, launchBrowser });
  }
  const text = message || buildDialogText({ action, purpose, detail });
  return new Promise((resolve) => {
    const plan = buildDialogCommand(platform, { message: text, title });
    const limit = Math.max(5000, Math.min(timeoutMs, 300000));
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    let child;
    try {
      child = run(
        plan.command,
        plan.args,
        { timeout: limit, windowsHide: true, killSignal: 'SIGKILL' },
        (err, stdout) => {
          if (err) {
            if (err.killed || err.code === 'ETIMEDOUT') {
              return done({ result: 'timeout' });
            }
            if (platform === 'darwin' && typeof err.code === 'number' && err.code !== 0) {
              return done({ result: 'deny' });
            }
            if (platform === 'linux' && typeof err.code === 'number' && err.code === 1) {
              return done({ result: 'deny' });
            }
            if (platform === 'linux' && typeof err.code === 'number' && err.code === 5) {
              // zenity 在超时/关闭窗口时返回 5
              return done({ result: 'deny' });
            }
            if (err.code === 'ENOENT') {
              return done({ result: 'unavailable', reason: `未找到弹窗程序：${plan.command}` });
            }
            return done({ result: 'unavailable', reason: err.message });
          }
          if (plan.approveOutput !== undefined) {
            return done({ result: String(stdout || '').includes(plan.approveOutput) ? 'approve' : 'deny' });
          }
          return done({ result: 'approve' });
        },
      );
    } catch (err) {
      return done({ result: 'unavailable', reason: err.message });
    }
    if (child && typeof child.on === 'function') {
      child.on('error', (err) => done({ result: 'unavailable', reason: err.message }));
    }
  });
}