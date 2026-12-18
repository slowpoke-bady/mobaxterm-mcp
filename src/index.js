#!/usr/bin/env node
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ElicitResultSchema } from '@modelcontextprotocol/sdk/types.js';
import iconv from 'iconv-lite';
import { HELP_TEXT, discoverIni, loadConfig } from './config.js';
import { filterSessions, findSession, loadForwards, loadSessions, maskText, publicForward, publicSession } from './sessions.js';
import { connect, download, exec, listRemote, upload } from './ssh.js';
import { classifyCommand } from './safety.js';
import { appendAudit, tailAudit, sanitizeAuditText } from './audit.js';
import { createPool } from './pool.js';
import { createForwardManager } from './forward.js';
import {
  loadMasterPassword,
  loadDecryptedPasswords,
  passwordForSession,
  detectMasterPasswordRequired,
  verifyMasterPassword,
  checkMasterPassword,
  saveEncryptedMasterPassword,
  migrateLegacyCredential,
} from './credentials.js';

const config = loadConfig(process.argv.slice(2));
if (config.help) {
  process.stderr.write(HELP_TEXT);
  process.exit(0);
}

const iniPath = config.iniPath || discoverIni(config.searchPaths);
if (!iniPath) {
  process.stderr.write('未找到 MobaXterm.ini。请使用 --ini <路径> 或设置 MOBAXTERM_INI_PATH。\n');
  process.exit(1);
}

let sessions = loadSessions(iniPath);
let iniForwards = loadForwards(iniPath);
process.stderr.write(`已从 ${maskText(iniPath)} 加载 ${sessions.length} 个会话\n`);

// 首次使用检测：判断 ini 是否需要主密码；若需要但未配置，提示调用「设置主密码」工具。
const decodeIni = (buf) => iconv.decode(buf, 'gbk');
const passwordRequirement = detectMasterPasswordRequired(iniPath, decodeIni);
let migration = migrateLegacyCredential();
if (migration.migrated) {
  process.stderr.write('检测到手动写入的明文主密码，已自动加密写入凭据文件\n');
}

// 若提供了主密码，则在本地从 MobaXterm 加密存储构建「会话 -> 密码」映射（仅内存，不落盘、不上传）
let masterPassword = loadMasterPassword();
let decodedPasswords = loadDecryptedPasswords(iniPath, masterPassword, decodeIni);
config.sessionPasswords = {
  get(session) { return passwordForSession(session, decodedPasswords); },
  size: decodedPasswords.size,
};
if (masterPassword) {
  process.stderr.write(`本地解密出 ${decodedPasswords.size} 条会话密码（仅内存使用）\n`);
} else if (decodedPasswords.size > 0) {
  process.stderr.write(`已通过旧版内置算法自动解密 ${decodedPasswords.size} 条会话密码（仅内存使用）\n`);
} else if (passwordRequirement.需要主密码) {
  process.stderr.write(`检测到 ${passwordRequirement.加密条目数} 条主密码加密的会话密码，尚未配置。请调用「检查凭证状态」与「设置主密码」工具。\n`);
} else {
  process.stderr.write('未检测到需主密码解密的条目，将使用通用凭证方式（私钥 / agent / 密码）\n');
}

const server = new McpServer({
  name: 'mobaxterm-mcp',
  version: '1.0.1',
});

// 连接复用池 + 空闲回收 + 端口转发管理器（隧道使用独立连接，随隧道关闭而断开）
const pool = createPool({
  max: Number(process.env.MOBAXTERM_POOL_SIZE) || 4,
  idleMs: Number(process.env.MOBAXTERM_POOL_IDLE_MS) || 5 * 60 * 1000,
});
const poolSweeper = setInterval(() => pool.sweep(), 60 * 1000);
if (poolSweeper.unref) poolSweeper.unref();
const forwarder = createForwardManager({ connectFn: connect });

// 成功响应统一序列化；失败响应输出中文错误与引导，且不含任何敏感值
const ok = (data) => ({ content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] });
const fail = (error) => {
  const payload = error?.candidates
    ? { 错误: error.message, 候选: error.candidates }
    : { 错误: `错误：${error.message}` };
  if (error?.code) payload.代码 = error.code;
  if (error?.hint) payload.提示 = error.hint;
  return { isError: true, content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }] };
};
const wrap = (fn) => async (args) => {
  try { return await fn(args); } catch (err) { return fail(err); }
};
const resolve = (args) => {
  const session = findSession(sessions, args.session);
  if (!session) throw new Error(`未知会话：${maskText(args.session)}`);
  return session;
};

// 需授权操作的确认流程：
// 1) 客户端支持 MCP elicitation 时，弹窗让用户勾选授权（推荐）；
// 2) 不支持时返回“需要授权”，只有用户明确同意后调用方带 userApproved=true 才能执行；
// 3) 用户拒绝/取消时直接不执行。
async function authorizeAction({ action, detail, userApproved }) {
  let caps;
  try { caps = server.server.getClientCapabilities?.(); } catch { caps = undefined; }
  if (caps?.elicitation && typeof server.server.elicitInput === 'function') {
    let res = null;
    try {
      // 直接发原始 elicitation/create 请求（而不是 elicitInput）：部分客户端会把
      // boolean 勾选回传成 "Yes"/"No" 字符串，SDK 内置的 schema 校验会把它判为非法并丢弃结果。
      res = await server.server.request(
        {
          method: 'elicitation/create',
          params: {
            mode: 'form',
            message: `${action}\n${detail}\n是否授权执行？`,
            requestedSchema: {
              type: 'object',
              properties: {
                authorize: {
                  type: 'boolean',
                  title: '授权执行',
                  description: '切到 Yes 后选择 Accept 回车；否则不会执行',
                  default: false,
                },
              },
              required: ['authorize'],
            },
          },
        },
        ElicitResultSchema,
      );
    } catch (err) {
      process.stderr.write(`弹窗授权请求失败，改用对话授权兜底：${err.message}\n`);
      res = null; // 声明支持但实际调用失败 → 走兜底流程
    }
    if (res) {
      // 不同客户端对 boolean 字段的回传形式不完全一致：可能为 true、1 或 "Yes"/"true" 等字符串
      const raw = res.content?.authorize;
      const affirmative = raw === true || raw === 1
        || (typeof raw === 'string' && ['true', 'yes', 'y', '1', '是'].includes(raw.trim().toLowerCase()));
      process.stderr.write(`弹窗授权结果：action=${res.action}, authorize=${JSON.stringify(raw)}\n`);
      const approved = res.action === 'accept' && affirmative;
      if (approved) {
        process.stderr.write(`用户已通过弹窗授权：${action}\n`);
        return { approved: true, source: 'elicit弹窗' };
      }
      return {
        approved: false,
        message: res.action === 'cancel' ? '用户取消了授权，操作未执行。' : '用户未授权该操作，未执行。',
      };
    }
  }
  if (userApproved === true) {
    process.stderr.write(`用户已在对话中授权：${action}\n`);
    return { approved: true, source: 'userApproved' };
  }
  return {
    approved: false,
    message: '该操作不是只读查询，需要用户授权后才可执行。当前客户端不支持弹窗授权：请把操作内容与原因展示给用户，得到用户明确同意后，再带 userApproved=true 重新调用；未获同意前不要执行。',
  };
}

server.registerTool('list_sessions', {
  title: '列出 MobaXterm 会话',
  description: '列出 MobaXterm.ini 中的会话，支持多条件筛选（全部为不区分大小写的子串匹配，端口为精确匹配）。主机与用户名默认遮蔽，仅当 reveal=true 且服务端允许时才显示明文。示例：{"group":"虚拟机"}、{"host":"192.168.2","port":22}、{"query":"mysql"}。',
  inputSchema: z.object({
    group: z.string().optional().describe('按分组筛选（子串匹配，不区分大小写）'),
    protocol: z.string().optional().describe('按协议筛选，例如 ssh'),
    query: z.string().optional().describe('按会话名称搜索'),
    host: z.string().optional().describe('按主机地址/IP 子串筛选（仅用于匹配，输出仍按 reveal 规则遮蔽）'),
    username: z.string().optional().describe('按登录用户名子串筛选（仅用于匹配，输出仍遮蔽）'),
    port: z.number().int().optional().describe('按端口精确筛选，例如 22 / 3389'),
    reveal: z.boolean().optional().describe('仅在服务端允许时显示未遮蔽的主机/用户名'),
  }),
}, wrap((args) => {
  const reveal = Boolean(args.reveal && config.reveal);
  const filtered = filterSessions(sessions, args);
  return ok({ 数量: filtered.length, 已显示明文: reveal, 会话: filtered.map((s) => publicSession(s, reveal)) });
}));

server.registerTool('get_session', {
  title: '获取会话详情',
  description: '按 id、名称或「分组/名称」获取单个会话。敏感字段默认遮蔽。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    reveal: z.boolean().optional(),
  }),
}, wrap((args) => {
  const session = resolve(args);
  const reveal = Boolean(args.reveal && config.reveal);
  return ok(publicSession(session, reveal));
}));

server.registerTool('ssh_test', {
  title: '测试 SSH 连接',
  description: '连接指定会话并立即断开，仅返回连通性与延迟，不返回任何敏感信息。',
  inputSchema: z.object({ session: z.string().describe('会话 id、名称，或「分组/名称」') }),
}, wrap(async (args) => {
  const session = resolve(args);
  const started = Date.now();
  const client = await connect(session, config);
  client.end();
  return ok({ 成功: true, 延迟毫秒: Date.now() - started, 协议: session.protocol });
}));

const clampNumber = (value, min, max, fallback) => {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(max, Math.max(min, Math.floor(n)));
};
const auditSession = (session) => ({
  id: session.id,
  名称: session.name,
  主机: maskText(session.host),
  端口: session.port,
});

// 并发受限的任务映射（用于批量执行）
async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  const runner = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await worker(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, runner));
  return results;
}

server.registerTool('ssh_exec', {
  title: '执行远程命令',
  description: '在 MobaXterm 会话上通过 SSH 执行命令。安全分级（白名单制）：只读查询白名单命令直接执行；其余命令（含未知命令、多行/heredoc、命令替换）一律需要用户授权；危险命令（如 rm -rf /、mkfs、关机、curl|sh）永久拒绝。默认 30 秒超时、输出上限 256KB，可用 timeoutMs / maxBytes 调整。所有决策与执行记录写入本地审计日志。输出默认遮蔽，除非 reveal=true。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    command: z.string().describe('要在远程主机执行的命令（单行；交互式命令不适用）'),
    timeoutMs: z.number().int().optional().describe('本次命令超时毫秒数（1000-600000，默认取服务端配置）'),
    maxBytes: z.number().int().optional().describe('stdout 与 stderr 各自最大字节数（1024-10485760，默认 262144）'),
    reveal: z.boolean().optional(),
    userApproved: z.boolean().optional().describe('仅当用户已在对话中明确授权该命令时传 true（仅用于客户端不支持弹窗授权的兜底）'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  const timeoutMs = clampNumber(args.timeoutMs, 1000, 600000, config.timeoutMs);
  const maxOutputBytes = clampNumber(args.maxBytes, 1024, 10 * 1024 * 1024, config.maxOutputBytes);

  const verdict = classifyCommand(args.command);
  const auditBase = {
    工具: 'ssh_exec',
    会话: auditSession(session),
    命令: sanitizeAuditText(args.command, maskText),
    分级: verdict.level,
    原因: verdict.reasons,
  };

  if (verdict.level === 'deny') {
    appendAudit({ ...auditBase, 决策: '拒绝', 授权来源: '策略' });
    throw new Error(`已拒绝执行危险命令（${verdict.reasons.join('；')}），此类命令永不允许执行。`);
  }
  let approvalSource = '只读白名单';
  if (verdict.level === 'confirm') {
    const auth = await authorizeAction({
      action: `请求在会话「${session.name}」上执行需授权的命令`,
      detail: `命令：${args.command}\n判定原因：${verdict.reasons.join('；')}`,
      userApproved: args.userApproved === true,
    });
    if (!auth.approved) {
      appendAudit({ ...auditBase, 决策: '未授权-未执行', 授权来源: '无' });
      return ok({
        已执行: false,
        需要授权: true,
        命令: args.command,
        原因: verdict.reasons,
        说明: auth.message,
      });
    }
    approvalSource = auth.source || '用户授权';
  }

  const started = Date.now();
  let client;
  try {
    client = await pool.get(session, config);
    const result = await exec(client, args.command, { ...config, timeoutMs, maxOutputBytes });
    const reveal = Boolean(args.reveal && config.reveal);
    const out = {
      ...result,
      stdout: reveal ? result.stdout : maskText(result.stdout),
      stderr: reveal ? result.stderr : maskText(result.stderr),
      reveal,
    };
    appendAudit({
      ...auditBase,
      决策: '已执行',
      授权来源: approvalSource,
      退出码: result.exitCode,
      耗时毫秒: Date.now() - started,
      输出已截断: Boolean(result.truncated),
    });
    return ok({ ...out, 超时毫秒: timeoutMs, 输出上限字节: maxOutputBytes });
  } catch (err) {
    if (client) pool.invalidate(session.id);
    appendAudit({
      ...auditBase,
      决策: '执行失败',
      授权来源: approvalSource,
      错误: err.message,
      耗时毫秒: Date.now() - started,
    });
    throw err;
  }
}));

server.registerTool('ssh_upload', {
  title: '通过 SFTP 上传文件',
  description: '把本地文件或目录上传到远程会话（目录会递归创建远端目录并逐个上传文件）。属于写操作，需要用户授权。本地路径必须在允许的目录范围内（默认当前工作目录，可用 MOBAXTERM_LOCAL_ROOTS 配置）。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    localPath: z.string().describe('本地文件路径（须在允许目录内）'),
    remotePath: z.string().describe('远程目标路径'),
    resume: z.boolean().optional().describe('是否断点续传，默认 true：远端已有同名部分文件时从末尾追加，已完整则跳过'),
    userApproved: z.boolean().optional().describe('仅当用户已在对话中明确授权该上传时传 true（仅用于客户端不支持弹窗授权的兜底）'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  const auditBase = {
    工具: 'ssh_upload',
    会话: auditSession(session),
    本地路径: sanitizeAuditText(args.localPath, maskText),
    远程路径: sanitizeAuditText(args.remotePath, maskText),
    分级: 'confirm',
    原因: ['上传文件属于写操作'],
  };
  const auth = await authorizeAction({
    action: `请求向会话「${session.name}」上传文件`,
    detail: `本地：${args.localPath}\n远程：${args.remotePath}`,
    userApproved: args.userApproved === true,
  });
  if (!auth.approved) {
    appendAudit({ ...auditBase, 决策: '未授权-未执行', 授权来源: '无' });
    return ok({ 已执行: false, 需要授权: true, 说明: auth.message });
  }
  const started = Date.now();
  let client;
  try {
    client = await pool.get(session, config);
    const result = await upload(client, session, args.localPath, args.remotePath, { ...config, resume: args.resume !== false });
    appendAudit({ ...auditBase, 决策: '已执行', 授权来源: auth.source || '用户授权', 字节数: result.bytes, 耗时毫秒: Date.now() - started });
    return ok(result);
  } catch (err) {
    if (client) pool.invalidate(session.id);
    appendAudit({ ...auditBase, 决策: '执行失败', 授权来源: auth.source || '用户授权', 错误: err.message, 耗时毫秒: Date.now() - started });
    throw err;
  }
}));

server.registerTool('ssh_download', {
  title: '通过 SFTP 下载文件',
  description: '把远程文件或目录下载到允许目录内的本地路径（目录会递归下载）。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    remotePath: z.string().describe('远程文件路径'),
    localPath: z.string().describe('本地保存路径（须在允许目录内）'),
    resume: z.boolean().optional().describe('是否断点续传，默认 true：本地已有同名部分文件时从断点追加，已完整则跳过'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  const auditBase = {
    工具: 'ssh_download',
    会话: auditSession(session),
    远程路径: sanitizeAuditText(args.remotePath, maskText),
    本地路径: sanitizeAuditText(args.localPath, maskText),
  };
  const started = Date.now();
  let client;
  try {
    client = await pool.get(session, config);
    const result = await download(client, session, args.remotePath, args.localPath, { ...config, resume: args.resume !== false });
    appendAudit({ ...auditBase, 决策: '已执行', 授权来源: '下载到允许目录（只读远端）', 字节数: result.bytes, 耗时毫秒: Date.now() - started });
    return ok(result);
  } catch (err) {
    if (client) pool.invalidate(session.id);
    appendAudit({ ...auditBase, 决策: '执行失败', 错误: err.message, 耗时毫秒: Date.now() - started });
    throw err;
  }
}));

server.registerTool('ssh_list', {
  title: '列出远程目录',
  description: '通过 SFTP 列出远程目录内容（只读，无需授权）。只返回名称/类型/大小/修改时间，不读取文件内容。示例：{"session":"虚拟机/root","path":"/var/log","limit":100}。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    path: z.string().optional().describe('远程目录路径，默认 "."（当前用户家目录）'),
    limit: z.number().int().optional().describe('最多返回条目数（默认 500，最大 5000）'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  let client;
  try {
    client = await pool.get(session, config);
    return ok(await listRemote(client, args.path || '.', args.limit || 500));
  } catch (err) {
    if (client) pool.invalidate(session.id);
    throw err;
  }
}));

server.registerTool('ssh_batch_exec', {
  title: '批量执行远程命令',
  description: '在多台会话上并发执行同一条命令并逐台汇总结果（巡检场景）。安全分级与 ssh_exec 完全一致：只读白名单命令直接执行；其余命令需一次授权（覆盖全部目标）；危险命令直接拒绝。sessions 省略时默认对全部 SSH 会话执行。示例：{"sessions":["虚拟机/root","虚拟机/yjs"],"command":"uptime && df -h /"}。',
  inputSchema: z.object({
    sessions: z.array(z.string()).optional().describe('目标会话列表（id / 名称 /「分组/名称」）；省略则对全部 SSH 会话执行'),
    command: z.string().describe('要执行的命令（单行，所有目标相同）'),
    concurrency: z.number().int().optional().describe('并发数（1-16，默认 4）'),
    timeoutMs: z.number().int().optional().describe('单台超时毫秒数（1000-600000）'),
    maxBytes: z.number().int().optional().describe('单台 stdout/stderr 各自最大字节数（1024-10485760）'),
    reveal: z.boolean().optional(),
    userApproved: z.boolean().optional().describe('仅当用户已在对话中明确授权该批量命令时传 true'),
  }),
}, wrap(async (args) => {
  const targets = args.sessions && args.sessions.length
    ? [...new Set(args.sessions.map((ref) => resolve({ session: ref }).id))].map((id) => sessions.find((s) => s.id === id))
    : sessions.filter((s) => s.protocol === 'ssh');
  if (!targets.length) throw new Error('没有可执行的 SSH 会话目标');
  const timeoutMs = clampNumber(args.timeoutMs, 1000, 600000, config.timeoutMs);
  const maxOutputBytes = clampNumber(args.maxBytes, 1024, 10 * 1024 * 1024, config.maxOutputBytes);
  const concurrency = clampNumber(args.concurrency, 1, 16, 4);
  const verdict = classifyCommand(args.command);
  const safeCommand = sanitizeAuditText(args.command, maskText);
  const auditBase = {
    工具: 'ssh_batch_exec',
    命令: safeCommand,
    分级: verdict.level,
    原因: verdict.reasons,
    目标数: targets.length,
  };
  if (verdict.level === 'deny') {
    appendAudit({ ...auditBase, 决策: '拒绝', 授权来源: '策略' });
    throw new Error(`已拒绝执行危险命令（${verdict.reasons.join('；')}），此类命令永不允许执行。`);
  }
  let approvalSource = '只读白名单';
  if (verdict.level === 'confirm') {
    const auth = await authorizeAction({
      action: `请求在 ${targets.length} 个会话上批量执行需授权的命令`,
      detail: `目标：${targets.map((s) => s.name).join('、')}\n命令：${args.command}\n判定原因：${verdict.reasons.join('；')}`,
      userApproved: args.userApproved === true,
    });
    if (!auth.approved) {
      appendAudit({ ...auditBase, 决策: '未授权-未执行', 授权来源: '无' });
      return ok({ 已执行: false, 需要授权: true, 目标数: targets.length, 命令: args.command, 原因: verdict.reasons, 说明: auth.message });
    }
    approvalSource = auth.source || '用户授权';
  }

  const started = Date.now();
  const reveal = Boolean(args.reveal && config.reveal);
  const results = await mapLimit(targets, concurrency, async (s) => {
    const t0 = Date.now();
    const brief = { id: s.id, 名称: s.name, 端口: s.port };
    let client;
    try {
      client = await pool.get(s, config);
      const r = await exec(client, args.command, { ...config, timeoutMs, maxOutputBytes });
      appendAudit({
        工具: 'ssh_batch_exec', 会话: auditSession(s), 命令: safeCommand, 分级: verdict.level, 原因: verdict.reasons,
        决策: '已执行', 授权来源: approvalSource, 退出码: r.exitCode, 耗时毫秒: Date.now() - t0,
      });
      return {
        会话: brief,
        成功: r.exitCode === 0,
        退出码: r.exitCode,
        耗时毫秒: Date.now() - t0,
        输出已截断: Boolean(r.truncated),
        stdout: reveal ? r.stdout : maskText(r.stdout),
        stderr: reveal ? r.stderr : maskText(r.stderr),
      };
    } catch (err) {
      if (client) pool.invalidate(s.id);
      appendAudit({
        工具: 'ssh_batch_exec', 会话: auditSession(s), 命令: safeCommand, 分级: verdict.level, 原因: verdict.reasons,
        决策: '执行失败', 授权来源: approvalSource, 错误: err.message, 耗时毫秒: Date.now() - t0,
      });
      const item = { 会话: brief, 成功: false, 错误: err.message, 耗时毫秒: Date.now() - t0 };
      if (err.code) item.代码 = err.code;
      if (err.hint) item.提示 = err.hint;
      return item;
    }
  });
  const succeeded = results.filter((r) => r.成功 === true).length;
  return ok({
    命令: args.command,
    分级: verdict.level,
    授权来源: approvalSource,
    并发: concurrency,
    目标数: targets.length,
    成功数: succeeded,
    失败数: targets.length - succeeded,
    总耗时毫秒: Date.now() - started,
    reveal,
    结果: results,
  });
}));

server.registerTool('ssh_forward', {
  title: 'SSH 端口转发（隧道）',
  description: '支持本地转发（等价 ssh -L）与远程转发（等价 ssh -R）。local：把本机 127.0.0.1:localPort 经会话转发到 remoteHost:remotePort（本地监听需授权）；remote：在远端 remoteBindHost:remotePort 监听并转发回本机 localHost:localPort（需授权）。可直接用 preset 指定 MobaXterm.ini [PortForwarding] 中保存的转发规则（名称或 id），自动匹配对应会话与端口。action=list 返回运行中的隧道与 ini 中的预设规则。示例：{"action":"list"}、{"action":"start","preset":"楼宇经济-nacos"}、{"action":"start","session":"跳板机","remoteHost":"10.0.0.5","remotePort":3306}、{"action":"start","direction":"remote","session":"跳板机","remotePort":13306,"localPort":3306}、{"action":"stop","id":"f1a2b3c4"}。',
  inputSchema: z.object({
    action: z.enum(['start', 'list', 'stop']).describe('操作类型：start 建立 / list 查看 / stop 停止'),
    direction: z.enum(['local', 'remote']).optional().describe('转发方向：local（默认，等价 -L）或 remote（等价 -R）'),
    preset: z.string().optional().describe('MobaXterm.ini 中保存的转发规则名称或 id（start 时可用，自动匹配会话与端口）'),
    session: z.string().optional().describe('会话 id / 名称 /「分组/名称」；使用 preset 时可省略'),
    localPort: z.number().int().optional().describe('local：本地监听端口（0 或省略表示自动分配）；remote：本地目标端口（必填）'),
    localHost: z.string().optional().describe('仅 remote：本地目标主机，默认 127.0.0.1'),
    remoteHost: z.string().optional().describe('仅 local：远端目标主机，默认 127.0.0.1'),
    remoteBindHost: z.string().optional().describe('仅 remote：远端监听地址，默认 127.0.0.1（出于安全仅允许回环地址）'),
    remotePort: z.number().int().optional().describe('local：远端目标端口（必填）；remote：远端监听端口（必填）'),
    id: z.string().optional().describe('action=stop 时指定隧道 id；省略则停止全部'),
    reveal: z.boolean().optional().describe('list 时仅在服务端允许时显示未遮蔽的预设主机/用户名'),
    userApproved: z.boolean().optional().describe('仅当用户已在对话中明确授权建立隧道时传 true'),
  }),
}, wrap(async (args) => {
  const reveal = Boolean(args.reveal && config.reveal);
  if (args.action === 'list') {
    return ok({
      隧道数: forwarder.size(),
      隧道: forwarder.list(),
      ini预设数: iniForwards.length,
      ini预设: iniForwards.map((f) => publicForward(f, reveal)),
      说明: 'ini 预设来自 MobaXterm.ini 的 [PortForwarding] 段，可用 ssh_forward action=start preset=<名称或id> 启动；启动前请确认该规则对应的会话已在本服务会话列表中。',
    });
  }
  if (args.action === 'stop') {
    const r = await forwarder.stop(args.id);
    if (r.已停止 > 0) appendAudit({ 工具: 'ssh_forward', 决策: '已执行', 说明: `停止隧道 ${args.id || '全部'}（${r.已停止} 条）` });
    return ok(r);
  }

  // 解析参数：preset 优先，从 ini 规则填充缺省值
  let direction = args.direction || 'local';
  let sessionRef = args.session;
  let localPort = args.localPort;
  let localHost = args.localHost;
  let remoteHost = args.remoteHost;
  let remoteBindHost = args.remoteBindHost;
  let remotePort = args.remotePort;
  let presetName;
  let synthetic = null;
  if (args.preset) {
    const preset = iniForwards.find((f) => f.id === args.preset || f.name === args.preset);
    if (!preset) throw new Error(`未找到转发预设：${maskText(args.preset)}（可用 ssh_forward action=list 查看）`);
    presetName = preset.name;
    direction = args.direction || preset.direction;
    remotePort = remotePort ?? preset.remotePort;
    localPort = localPort ?? (preset.localPort || (direction === 'local' ? 0 : undefined));
    if (preset.direction === 'local') {
      remoteHost = remoteHost || preset.remoteHost;
      localHost = localHost || '127.0.0.1';
    } else {
      remoteBindHost = remoteBindHost || preset.remoteHost;
      localHost = localHost || preset.remoteHost;
      localPort = args.localPort ?? preset.localPort;
    }
    if (!sessionRef) {
      const matched = sessions.find((s) => s.host === preset.sshHost && s.port === preset.sshPort && (!preset.sshUsername || s.username === preset.sshUsername));
      sessionRef = matched ? matched.id : `__synthetic__:${preset.sshHost}:${preset.sshPort}:${preset.sshUsername}`;
      if (!matched) {
        // 允许连接未在书签中保存的 ini 转发目标（仍使用本地已解密的密码映射）
        synthetic = {
          id: 'pf_' + preset.id,
          name: preset.name,
          group: '/PortForwarding',
          host: preset.sshHost,
          port: preset.sshPort,
          username: preset.sshUsername,
          protocol: 'ssh',
        };
      }
    }
  }

  let session;
  if (args.session || (sessionRef && !sessionRef.startsWith('__synthetic__:'))) {
    session = resolve({ session: sessionRef });
  } else if (synthetic) {
    session = synthetic;
  } else {
    throw new Error('action=start 时必须提供 session 或 preset');
  }
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  if (direction === 'remote') {
    if (remotePort == null) throw new Error('远端转发（remote）必须提供 remotePort（远端监听端口）');
    if (localPort == null) throw new Error('远端转发（remote）必须提供 localPort（本地目标端口）');
  } else if (remotePort == null) {
    throw new Error('本地转发（local）必须提供 remotePort（远端目标端口）');
  }

  const localPortShown = localPort == null ? 0 : localPort;
  const detail = direction === 'remote'
    ? `方向：远程转发（-R）\n远端监听：${remoteBindHost || '127.0.0.1'}:${remotePort}\n本地目标：${localHost || '127.0.0.1'}:${localPort}\n会话：${session.name}`
    : `方向：本地转发（-L）\n本地监听：127.0.0.1:${localPortShown}\n远端目标：${remoteHost || '127.0.0.1'}:${remotePort}\n会话：${session.name}`;
  const auth = await authorizeAction({
    action: `请求在会话「${session.name}」上建立 SSH 端口转发${presetName ? `（预设：${presetName}）` : ''}`,
    detail,
    userApproved: args.userApproved === true,
  });
  if (!auth.approved) {
    appendAudit({ 工具: 'ssh_forward', 会话: auditSession(session), 命令: `forward ${direction} ${detail.replace(/\n/g, '；')}`, 决策: '未授权-未执行', 授权来源: '无' });
    return ok({ 已执行: false, 需要授权: true, 说明: auth.message });
  }
  const meta = direction === 'remote'
    ? await forwarder.start({
        direction: 'remote', session, config,
        remoteBindHost: remoteBindHost || '127.0.0.1', remotePort,
        localHost: localHost || '127.0.0.1', localPort,
      })
    : await forwarder.start({
        direction: 'local', session, config,
        localHost: '127.0.0.1', localPort: localPortShown,
        remoteHost: remoteHost || '127.0.0.1', remotePort,
      });
  appendAudit({
    工具: 'ssh_forward', 会话: auditSession(session),
    命令: `forward ${meta.方向} ${meta.方向 === 'remote' ? `${meta.远端监听} -> ${meta.本地目标}` : `${meta.本地监听} -> ${meta.远端目标}`}（隧道 ${meta.id}）`,
    决策: '已执行', 授权来源: auth.source || '用户授权',
  });
  return ok({
    已执行: true,
    授权来源: auth.source || '用户授权',
    ...meta,
    ...(presetName ? { 预设: presetName } : {}),
    说明: meta.方向 === 'remote'
      ? '远程隧道已建立：在远端主机连接「远端监听」地址的流量会经该会话转发到本机「本地目标」。不再使用时调用 ssh_forward action=stop 停止。'
      : '本地隧道已建立：连接本机「本地监听」地址即可经该会话访问「远端目标」。不再使用时调用 ssh_forward action=stop 停止。',
  });
}));

server.registerTool('ssh_close', {
  title: '关闭复用的 SSH 连接',
  description: '关闭连接池中复用的 SSH 连接（不传 session 则全部关闭）。连接池默认保留最多 4 条连接、空闲 5 分钟自动回收；连接异常或执行失败会自动丢弃并重新握手。',
  inputSchema: z.object({
    session: z.string().optional().describe('指定会话 id / 名称 /「分组/名称」；省略则关闭全部复用连接'),
  }),
}, wrap((args) => {
  if (args.session) {
    const s = resolve(args);
    const closed = pool.invalidate(s.id);
    return ok({ 已关闭: closed ? 1 : 0, 说明: closed ? '已关闭该会话的复用连接，下次调用会重新握手。' : '该会话当前没有复用连接。' });
  }
  const closed = pool.closeAll();
  return ok({ 已关闭: closed, 剩余连接数: pool.stats().当前连接数 });
}));

server.registerTool('audit_tail', {
  title: '查看审计日志',
  description: '查看本地审计日志（默认 ~/.mobaxterm-mcp/audit.log）的最近记录：每次远程执行、授权、拒绝都会记录（命令已脱敏、不含任何密码）。可按决策结果过滤。',
  inputSchema: z.object({
    limit: z.number().int().optional().describe('返回最近多少条，默认 20，上限 500'),
    decision: z.string().optional().describe('按决策过滤，例如：已执行 / 未授权-未执行 / 拒绝 / 执行失败'),
  }),
}, wrap((args) => ok(tailAudit({ limit: args.limit, decision: args.decision }))));

server.registerTool('credential_status', {
  title: '检查凭证状态',
  description: '首次使用时先调用本工具：检查是否需要 MobaXterm 主密码、是否已安全配置、可解密多少条会话密码。不显示任何密码明文。',
}, wrap(() => {
  // 运行期间若又手工写入明文，调用本工具时立即检测并加密
  const recheck = migrateLegacyCredential();
  if (recheck.migrated) {
    migration = recheck;
    masterPassword = loadMasterPassword();
    decodedPasswords = loadDecryptedPasswords(iniPath, masterPassword, decodeIni);
    config.sessionPasswords.size = decodedPasswords.size;
    process.stderr.write('检测到手工写入的明文主密码，已自动加密写入凭据文件\n');
  }
  const configured = Boolean(masterPassword);
  const requiresConfig = passwordRequirement.需要主密码 || (passwordRequirement.疑似旧版主密码条目数 || 0) > 0;
  return ok({
    需要主密码: passwordRequirement.需要主密码,
    加密条目数: passwordRequirement.加密条目数,
    密码条目数: passwordRequirement.密码条目数,
    已设置主密码标记: passwordRequirement.主密码标记,
    疑似旧版主密码条目数: passwordRequirement.疑似旧版主密码条目数 || 0,
    旧版混淆条目数: passwordRequirement.旧版混淆条目数 || 0,
    判断依据: passwordRequirement.依据,
    主密码已配置: configured,
    启动时发现明文并已加密: migration.migrated,
    可解密会话密码数: decodedPasswords.size,
    支持的加密版本: ['v25+（_@ 行内随机 IV）', '≤v24（固定 IV 主密码）', '旧版字符表混淆（无主密码）', '明文'],
    存储方式: '密文 + 独立随机密钥文件（AES-256-GCM + scrypt + 本机绑定）',
    下一步: requiresConfig
      ? (configured ? '主密码已配置；若连接失败请确认该会话已在 MobaXterm 保存密码。' : '请调用「设置主密码」工具，传入 MobaXterm 主密码。')
      : (decodedPasswords.size > 0
        ? `已自动解密 ${decodedPasswords.size} 条已保存的会话密码，可直接连接。`
        : '无需主密码；连接失败时可改用私钥 / agent / 密码凭证。'),
  });
}));

server.registerTool('setup_master_password', {
  title: '设置主密码（首次使用）',
  description: '首次使用时调用：传入 MobaXterm 主密码，先本地校验是否正确，再以强加密写入凭据文件。主密码仅在本机内存与密文文件中存在，绝不上传网络、不写日志。',
  inputSchema: z.object({
    masterPassword: z.string().optional().describe('MobaXterm 主密码。仅在需要时提供；写入后立即加密，不会回显'),
    force: z.boolean().optional().describe('已配置时是否覆盖，默认 false'),
  }),
}, wrap((args) => {
  if (!passwordRequirement.密码条目数) {
    return ok({ 需要主密码: false, 说明: '当前 MobaXterm.ini 中没有保存任何会话密码，无需设置主密码。' });
  }
  if (masterPassword && !args.force) {
    return ok({ 已配置: true, 说明: '主密码已配置。如需更换，请传入 force=true 并设置新的 masterPassword。' });
  }
  const pwd = (args.masterPassword || '').trim();
  if (!pwd) {
    return ok({
      需要输入: true,
      请提供: 'masterPassword（你在 MobaXterm 中设置的主密码）',
      说明: '请先在 MobaXterm 中确认主密码可正常打开会话。输入后本地校验并加密写入，不上传互联网。',
    });
  }
  const check = checkMasterPassword(iniPath, pwd, decodeIni);
  if (!check.正确) {
    throw new Error(`主密码校验失败：只能解密 ${check.可解密条数}/${check.总条目数} 条密码记录，请确认主密码是否正确（区分大小写）。`);
  }
  const saved = saveEncryptedMasterPassword(pwd);
  masterPassword = pwd;
  decodedPasswords = loadDecryptedPasswords(iniPath, masterPassword, decodeIni);
  config.sessionPasswords.size = decodedPasswords.size;
  appendAudit({ 工具: 'setup_master_password', 决策: '已执行', 说明: '主密码本地校验通过并加密保存（不记录密码内容）' });
  return ok({
    成功: true,
    可解密会话密码数: decodedPasswords.size,
    加密方案: 'AES-256-GCM（256 位密钥） + scrypt（N=131072,r=8,p=1） + 本机绑定',
    存储说明: '凭据文件仅保存密文；解密所需的随机密钥单独存放在隐藏文件中，两个文件缺一不可。',
    注意: '其他已运行的 MCP 客户端需重启后才能读取新配置。',
    密钥文件: saved.keyFile,
  });
}));

server.registerTool('reload_sessions', {
  title: '重新加载会话',
  description: '在 MobaXterm 中修改会话后，重新读取 MobaXterm.ini。',
}, wrap(() => {
  sessions = loadSessions(iniPath);
  iniForwards = loadForwards(iniPath);
  return ok({ 数量: sessions.length, 转发预设数: iniForwards.length });
}));

const shutdown = () => {
  try { pool.closeAll(); } catch { /* 忽略 */ }
  forwarder.stop().catch(() => {});
  server.close().finally(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

// 不写成顶层 await：SEA 单文件打包为 CommonJS 时不支持顶层 await
server.connect(new StdioServerTransport()).catch((err) => {
  process.stderr.write(`连接 MCP 传输失败：${err.message}\n`);
  process.exit(1);
});
