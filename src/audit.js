// 授权与执行审计日志：本地 JSONL 追加写，只记录，不上传。
// 默认路径 ~/.mobaxterm-mcp/audit.log，可用环境变量 MOBAXTERM_AUDIT_LOG 覆盖。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function auditLogPath(config = {}) {
  return config.auditLogPath || process.env.MOBAXTERM_AUDIT_LOG || path.join(os.homedir(), '.mobaxterm-mcp', 'audit.log');
}

// 追加一条审计记录；写入失败只告警，不影响主流程
export function appendAudit(entry, config = {}) {
  const file = auditLogPath(config);
  const record = { 时间: new Date().toISOString(), ...entry };
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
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
