// 本机交互输入 MobaXterm 主密码：先本地校验，正确后才加密写入。
// 密码只从终端 stdin 读取且不回显：不进聊天、不进命令行历史、不上传。
import iconv from 'iconv-lite';
import { discoverIni, loadConfig } from './src/config.js';
import { checkMasterPassword, saveEncryptedMasterPassword } from './src/credentials.js';

const decode = (b) => iconv.decode(b, 'gbk');

// 读取一行且不回显（逐字符读原始流，避免 ANSI 转义序列污染输入）
// 非交互环境（stdin 不是终端）时退化为直接读取一行，便于脚本/管道调用。
function readHidden(promptText) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    if (!stdin.isTTY) {
      let data = '';
      stdin.setEncoding('utf8');
      stdin.on('data', (c) => { data += c; });
      stdin.on('end', () => resolve((data.split(/\r?\n/)[0] || '').trim()));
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

const ini = discoverIni(loadConfig([]).searchPaths);
if (!ini) {
  console.log('未找到 MobaXterm.ini');
  process.exit(1);
}

const masterPassword = (await readHidden('请输入 MobaXterm 主密码（输入不回显）：')).trim();
if (!masterPassword) {
  console.log('未输入密码，已取消');
  process.exit(0);
}

// 本地预校验：解不开真实条目就直接拒绝，绝不写错密码
const check = checkMasterPassword(ini, masterPassword, decode);
if (!check.正确) {
  console.log(`校验失败：该主密码只能解开 ${check.可解密条数}/${check.总条目数} 条记录，未写入任何内容。请确认输入无误（区分大小写）后重试。`);
  process.exit(2);
}
console.log(`本地校验通过（可解密 ${check.可解密条数}/${check.总条目数} 条），正在加密写入…`);
saveEncryptedMasterPassword(masterPassword);
console.log('已写入加密凭据。');
