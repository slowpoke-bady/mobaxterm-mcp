// 本机系统弹窗授权：当 MCP 客户端不弹授权窗口（不支持 elicitation，或声明支持却立即返回取消）时，
// 由服务进程在本机桌面弹出系统原生确认框，用户点「是/允许」才执行。
// 仅使用系统自带能力：Windows PowerShell + WinForms、macOS osascript、Linux zenity；
// 无法弹窗（无桌面环境、程序缺失、被环境变量关闭）时返回 unavailable，由调用方回退对话授权。
import { execFile } from 'node:child_process';

const OFF_RE = /^(0|off|false|no)$/i;
const isDisabled = () => OFF_RE.test(String(process.env.MOBAXTERM_NATIVE_DIALOG || '').trim());
const DEFAULT_TIMEOUT_MS = 60000;

function encodeText(text) {
  return Buffer.from(String(text), 'utf8').toString('base64');
}

// 构造本机弹窗命令（纯函数，便于单元测试）。文本通过 base64 或参数数组传递，避免命令注入与转义问题。
export function buildDialogCommand(platform, { message, title }) {
  if (platform === 'win32') {
    const script = [
      'Add-Type -AssemblyName System.Windows.Forms',
      `$m=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encodeText(message)}'))`,
      `$t=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encodeText(title)}'))`,
      "$r=[Windows.Forms.MessageBox]::Show($m,$t,[Windows.Forms.MessageBoxButtons]::YesNo,[Windows.Forms.MessageBoxIcon]::Warning,[Windows.Forms.MessageBoxDefaultButton]::Button2)",
      "if($r -eq 'Yes'){exit 0}else{exit 1}",
    ].join('; ');
    return {
      command: 'powershell.exe',
      args: ['-NoProfile', '-NonInteractive', '-STA', '-Command', script],
      approveExitCode: 0,
    };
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

// 弹出本机确认框。返回 { result: 'approve' | 'deny' | 'timeout' | 'unavailable', reason? }
export function showNativeConfirm({
  message,
  title = 'mobaxterm-mcp 授权确认',
  timeoutMs = Number(process.env.MOBAXTERM_DIALOG_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
  platform = process.platform,
  run = execFile,
} = {}) {
  return new Promise((resolve) => {
    if (isDisabled()) return resolve({ result: 'unavailable', reason: '已通过 MOBAXTERM_NATIVE_DIALOG 关闭本机弹窗' });
    const plan = buildDialogCommand(platform, { message, title });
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
            if (platform === 'win32' && typeof err.code === 'number' && err.code !== 0) {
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
