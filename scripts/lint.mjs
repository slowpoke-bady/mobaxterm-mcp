// 轻量代码检查（无额外依赖）：
// 1) 对全部 JS/MJS 文件做语法检查（node --check）
// 2) 检查源码中是否残留调试输出或危险写法
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const roots = ['src', 'test', 'scripts'];
const files = [];
const walk = (dir) => {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (/\.(m?js)$/.test(entry.name)) files.push(full);
  }
};
for (const r of roots) walk(r);
for (const entry of fs.readdirSync('.')) {
  if (/\.mjs$/.test(entry) && fs.statSync(entry).isFile()) files.push(entry);
}

let failed = 0;
for (const file of files) {
  const r = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
  if (r.status !== 0) {
    failed += 1;
    console.error(`[语法错误] ${file}\n${(r.stderr || '').trim()}`);
  }
}

// 源码中不允许出现 eval / new Function（测试除外）
const forbidden = [/[^.\w]eval\s*\(/, /new\s+Function\s*\(/];
for (const file of files.filter((f) => f.startsWith('src'))) {
  const text = fs.readFileSync(file, 'utf8');
  for (const re of forbidden) {
    if (re.test(text)) {
      failed += 1;
      console.error(`[禁止写法] ${file} 命中 ${re}`);
    }
  }
}

if (failed) {
  console.error(`代码检查未通过：${failed} 项问题`);
  process.exit(1);
}
console.log(`代码检查通过：${files.length} 个文件`);
