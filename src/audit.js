// 授权与执行审计日志：本地 JSONL 追加写，只记录，不上传。
// 默认路径 ~/.mobaxterm-mcp/audit.log，可用环境变量 MOBAXTERM_AUDIT_LOG 覆盖。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function auditLogPath(config = {}) {
  return config.auditLogPath || process.env.MOBAXTERM_AUDIT_LOG || path.join(os.homedir(), '.mobaxterm-mcp', 'audit.log');
}

// 单文件超过 5MB 自动滚动为 audit.log.1（旧的 .1 被覆盖，最多保留一代）
const MAX_AUDIT_BYTES = 5 * 1024 * 1024;

function rotateIfNeeded(file) {
  try {
    if (fs.statSync(file).size < MAX_AUDIT_BYTES) return;
    try { fs.rmSync(`${file}.1`, { force: true }); } catch { /* 忽略 */ }
    fs.renameSync(file, `${file}.1`);
    process.stderr.write(`审计日志已达 5MB，已滚动为 ${path.basename(file)}.1\n`);
  } catch { /* 文件不存在等情况忽略 */ }
}

// 追加一条审计记录；写入失败只告警，不影响主流程
export function appendAudit(entry, config = {}) {
  const file = auditLogPath(config);
  const record = { 时间: new Date().toISOString(), ...entry };
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    rotateIfNeeded(file);
    fs.appendFileSync(file, `${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 });
    return true;
  } catch (err) {
    process.stderr.write(`写入审计日志失败（不影响本次操作）：${err.message}\n`);
    return false;
  }
}

// 清洗要写入日志的命令文本：先脱敏，再遮蔽常见口令参数，最后限制长度
export function sanitizeAuditText(text, maskFn = (x) => x) {
  const s = String(text ?? '').slice(0, 1000);
  return maskFn(s)
    .replace(/((?:^|\s)(?:--?password|--?passwd|--?token|--?secret|--?api-key)(?:=|\s+))\S+/gi, '$1***')
    .replace(/((?:^|\s)-p)[^\s-]\S*/g, '$1***');
}

// 清理旧审计记录：保留最近 keep 条（默认 1000，上限 100000），返回删除条数。
// 清理本身会写一条记录，保证操作可追溯。
export function pruneAudit({ keep = 1000 } = {}, config = {}) {
  const file = auditLogPath(config);
  const n = Math.max(1, Math.min(100000, Number(keep) || 1000));
  try {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean);
    if (lines.length <= n) return { 已删除: 0, 剩余: lines.length, 文件: file };
    const removed = lines.length - n;
    const kept = lines.slice(-n);
    kept.push(JSON.stringify({ 时间: new Date().toISOString(), 工具: 'audit_prune', 决策: '已执行', 说明: `清理审计日志，保留最近 ${n} 条，删除 ${removed} 条` }));
    fs.writeFileSync(file, `${kept.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });
    return { 已删除: removed, 剩余: n + 1, 文件: file };
  } catch (err) {
    if (err.code === 'ENOENT') return { 已删除: 0, 剩余: 0, 文件: file, 说明: '尚无审计日志' };
    throw err;
  }
}

// 读取最近 limit 条记录（默认 20，最多 500），可按决策结果过滤
export function tailAudit({ limit = 20, decision } = {}, config = {}) {
  const file = auditLogPath(config);
  let lines = [];
  try {
    lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean);
  } catch {
    return { 文件: file, 总条数: 0, 记录: [], 说明: '尚无审计日志（还未发生远程执行或授权请求）。' };
  }
  const n = Math.max(1, Math.min(500, Number(limit) || 20));
  const parsed = lines.slice(-n * 2).map((line) => {
    try { return JSON.parse(line); } catch { return { 原始行: line }; }
  });
  const filtered = decision ? parsed.filter((r) => r.决策 === decision) : parsed;
  return {
    文件: file,
    总条数: lines.length,
    返回条数: Math.min(n, filtered.length),
    记录: filtered.slice(-n),
  };
}
