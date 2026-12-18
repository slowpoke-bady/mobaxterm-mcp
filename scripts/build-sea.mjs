// 构建 Windows 单文件可执行程序（Node SEA：esbuild 打包 + postject 注入）
// 用法（仅限 Windows）：npm run build:sea
// 产物：dist/mobaxterm-mcp-windows-x64.exe、.zip 及 SHA256SUMS-windows-x64.txt
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, 'dist');

// MobaXterm 只在 Windows 上运行，本脚本只构建 windows-x64
if (process.platform !== 'win32' || process.arch !== 'x64') {
  console.error(`仅支持在 Windows x64 上构建（当前：${process.platform}/${process.arch}）。MobaXterm 只有 Windows 版本，不提供 macOS / Linux 可执行包。`);
  process.exit(1);
}

const platform = 'windows';
const arch = 'x64';
const exeName = `mobaxterm-mcp-${platform}-${arch}.exe`;
const exePath = path.join(dist, exeName);
const bundlePath = path.join(dist, 'mobaxterm-mcp.cjs');
const blobPath = path.join(dist, 'mobaxterm-mcp.blob');
const configPath = path.join(dist, 'sea-config.json');

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: 'utf8',
    stdio: options.capture ? 'pipe' : 'inherit',
    ...options,
  });
  if (result.error) throw new Error(`${command} 执行失败：${result.error.message}`);
  return result;
}

function fail(message, result) {
  console.error(`\n${message}`);
  if (result) {
    console.error(`退出码：${result.status}，信号：${result.signal || '无'}${result.error ? `，错误：${result.error.message}` : ''}`);
  }
  if (result && result.stderr) console.error(result.stderr.trim().slice(0, 2000));
  if (result && result.stdout) console.error(result.stdout.trim().slice(0, 1000));
  process.exit(1);
}

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(dist, { recursive: true });

console.log(`[1/5] 使用 esbuild 打包：${platform}-${arch}`);
try {
  await build({
    entryPoints: [path.join(root, 'src', 'index.js')],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node22',
    outfile: bundlePath,
    // ssh2 的 cpu-features 与 sshcrypto.node 均为可选原生依赖，不存在时会自动降级为纯 JS 实现
    external: ['cpu-features'],
    plugins: [{
      name: 'external-node-addons',
      setup(pluginBuild) {
        pluginBuild.onResolve({ filter: /\.node$/ }, (args) => ({ path: args.path, external: true }));
      },
    }],
    logLevel: 'warning',
    banner: {
      js: '// 由 mobaxterm-mcp 构建脚本打包生成，请勿手工修改。',
    },
  });
} catch (err) {
  console.error('esbuild 打包失败：', err.message);
  process.exit(1);
}

console.log('[2/5] 生成 SEA 配置与 blob');
fs.writeFileSync(configPath, JSON.stringify({
  main: 'dist/mobaxterm-mcp.cjs',
  output: 'dist/mobaxterm-mcp.blob',
  disableExperimentalSEAWarning: true,
  useSnapshot: false,
  useCodeCache: false,
}, null, 2));

const blobBuild = run(process.execPath, ['--experimental-sea-config', configPath], { capture: true });
if (blobBuild.status !== 0 || !fs.existsSync(blobPath)) fail('生成 SEA blob 失败', blobBuild);

console.log('[3/5] 复制 Node 运行时并注入 blob');
fs.copyFileSync(process.execPath, exePath);

const postjectCli = path.join(root, 'node_modules', 'postject', 'dist', 'cli.js');
const postjectArgs = [
  postjectCli,
  exePath,
  'NODE_SEA_BLOB',
  blobPath,
  '--sentinel-fuse',
  'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2',
  '--overwrite',
];
const inject = run(process.execPath, postjectArgs, { capture: true });
if (inject.status !== 0) fail('postject 注入失败', inject);

fs.rmSync(bundlePath, { force: true });
fs.rmSync(blobPath, { force: true });
fs.rmSync(configPath, { force: true });

console.log('[4/5] 冒烟验证：--help');
const smoke = run(exePath, ['--help'], { capture: true, timeout: 20000 });
if (smoke.status !== 0) fail('可执行文件冒烟验证失败（--help 未返回 0）', smoke);
console.log('  冒烟验证通过（--help 正常输出）');

console.log('[5/5] 生成压缩包与校验值');
const archiveName = `mobaxterm-mcp-${platform}-${arch}.zip`;
const archivePath = path.join(dist, archiveName);
// Windows 自带的 bsdtar 可按扩展名生成 zip；显式指定路径避免误用 Git 自带的 GNU tar
const systemTar = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe');
const tarBin = fs.existsSync(systemTar) ? systemTar : 'tar';
const archive = run(tarBin, ['-a', '-cf', archiveName, exeName], { capture: true, cwd: dist });
if (archive.status !== 0) fail('生成压缩包失败（tar 不可用或参数不兼容）', archive);

const hash = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const checksumName = `SHA256SUMS-${platform}-${arch}.txt`;
const lines = [exeName, archiveName].map((name) => `${hash(path.join(dist, name))}  ${name}`);
fs.writeFileSync(path.join(dist, checksumName), `${lines.join('\n')}\n`);

const sizeMB = (file) => (fs.statSync(file).size / 1024 / 1024).toFixed(1);
console.log(`\n构建完成：`);
console.log(`  可执行文件：dist/${exeName}（${sizeMB(exePath)} MB）`);
console.log(`  压缩包：    dist/${archiveName}（${sizeMB(archivePath)} MB）`);
console.log(`  校验值：    dist/${checksumName}`);
console.log(lines.join('\n'));
