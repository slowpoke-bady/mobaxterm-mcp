import fs from 'node:fs';

// 非交互环境（管道/脚本）缓存全部输入行，支持连续多次提示
let pipedLines = null;
function nextPipedLine() {
  if (pipedLines === null) {
    let data = '';
    try { data = fs.readFileSync(0, 'utf8'); } catch { data = ''; }
    pipedLines = data.split(/\r?\n/);
  }
  return pipedLines.length ? pipedLines.shift().trim() : '';
}

// 终端无回显输入（用于主密码 / 备份口令）：不进聊天、不进命令行历史、不落盘。
// 逐字符读取原始流，避免 ANSI 转义序列污染输入；非交互环境退化为逐行读取，便于管道/脚本调用。
export function readHidden(promptText) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    if (!stdin.isTTY) {
      resolve(nextPipedLine());
      return;
    }
    stdout.write(promptText);
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const onData = (ch) => {
      if (ch === '\r' || ch === '\n' || ch === '\u0003' || ch === '\u0004') {
        if (ch === '\u0003' || ch === '\u0004') value = '';
        stdin.removeListener('data', onData);
        stdin.setRawMode(Boolean(wasRaw));
        stdin.pause();
        stdout.write('\n');
        resolve(value);
        return;
      }
      if (ch === '\u007f' || ch === '\b') {
        if (value.length) value = value.slice(0, -1);
        return;
      }
      // 忽略控制字符，防止转义序列混入
      if (ch < ' ') return;
      value += ch;
    };
    stdin.on('data', onData);
  });
}
