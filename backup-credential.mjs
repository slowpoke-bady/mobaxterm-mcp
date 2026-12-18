// 凭据加密备份 / 恢复（换机、重装时迁移主密码）：
//   npm run backup:export -- D:/backup/moba.cred.bak.json   用备份口令加密导出当前主密码
//   npm run backup:import -- D:/backup/moba.cred.bak.json   在新机器上用备份口令恢复
// 备份文件只含密文（scrypt + AES-256-GCM），不含明文；口令从终端输入且不回显。
import fs from 'node:fs';
import iconv from 'iconv-lite';
import { discoverIni, loadConfig } from './src/config.js';
import { loadMasterPassword, saveEncryptedMasterPassword, checkMasterPassword, loadDecryptedPasswords } from './src/credentials.js';
import { exportBackupFile, importBackupFile } from './src/backup.js';
import { readHidden } from './src/prompt.js';

const decode = (b) => iconv.decode(b, 'gbk');
const [action, file] = process.argv.slice(2);
if (!action || !file || !['export', 'import'].includes(action)) {
  console.log('用法：');
  console.log('  node backup-credential.mjs export <备份文件路径>   加密导出当前主密码');
  console.log('  node backup-credential.mjs import <备份文件路径>   从备份恢复主密码');
  process.exit(1);
}

if (action === 'export') {
  const current = loadMasterPassword();
  if (!current) {
    console.log('未找到已保存的主密码（环境变量或加密凭据文件），无法导出。');
    process.exit(2);
  }
  const p1 = (await readHidden('请设置备份口令（至少 8 位，输入不回显）：')).trim();
  if (p1.length < 8) { console.log('备份口令至少 8 位，已取消。'); process.exit(2); }
  const p2 = (await readHidden('请再次输入备份口令确认：')).trim();
  if (p1 !== p2) { console.log('两次输入不一致，已取消。'); process.exit(2); }
  const r = exportBackupFile(file, current, p1);
  console.log(`已导出加密备份：${r.file}`);
  console.log('备份文件仅含密文，可拷贝到新机器后用 import 恢复；请妥善保管备份口令。');
  process.exit(0);
}

if (action === 'import') {
  if (!fs.existsSync(file)) { console.log(`备份文件不存在：${file}`); process.exit(2); }
  const pwd = (await readHidden('请输入备份口令（输入不回显）：')).trim();
  const plain = importBackupFile(file, pwd);
  if (!plain) { console.log('恢复失败：备份口令错误，或备份文件已损坏/被篡改。'); process.exit(2); }

  const ini = discoverIni(loadConfig([]).searchPaths);
  let check = null;
  if (ini) {
    check = checkMasterPassword(ini, plain, decode);
    if (!check.正确) {
      console.log(`恢复失败：解密出的主密码只能解开 ${check.可解密条数}/${check.总条目数} 条本机记录，已中止（未写入）。`);
      process.exit(2);
    }
  } else {
    console.log('未找到本机 MobaXterm.ini，跳过本地校验，直接写入加密凭据。');
  }
  const saved = saveEncryptedMasterPassword(plain);
  const count = loadDecryptedPasswords(ini || '', plain, decode).size;
  console.log(`已恢复主密码并加密写入（存储方式：${saved.backend || 'machine'}）${ini ? `，可解密 ${count} 条会话密码` : ''}。`);
  process.exit(0);
}
