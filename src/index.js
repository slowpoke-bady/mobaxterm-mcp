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
import { explainCommand, explainUpload } from './explain.js';
import {
  buildKillCommand, buildListCommand, buildOutputCommand, buildStartCommand, buildStatusCommand,
  newTaskId, parseKill, parseList, parseStatus,
} from './tasks.js';
import { appendAudit, tailAudit, sanitizeAuditText, pruneAudit } from './audit.js';
import { createPool } from './pool.js';
import { createForwardManager } from './forward.js';
import { showNativeConfirm } from './popup.js';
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
  version: '1.1.0',
});

// 连接复用池 + 空闲回收 + 端口转发管理器（隧道使用独立连接，随隧道关闭而断开）
const pool = createPool({
  max: Number(process.env.MOBAXTERM_POOL_SIZE) || 4,
  idleMs: Number(process.env.MOBAXTERM_POOL_IDLE_MS) || 5 * 60 * 1000,
});
const poolSweeper = setInterval(() => pool.sweep(), 60 * 1000);
if (poolSweeper.unref) poolSweeper.unref();
const forwarder = createForwardManager({ connectFn: connect });

// 成功响应统一序列化（紧凑 JSON，省 token）；失败响应输出中文错误与引导，且不含任何敏感值
const ok = (data) => ({ content: [{ type: 'text', text: JSON.stringify(data) }] });
const fail = (error) => {
  const payload = error?.candidates
    ? { 错误: error.message, 候选: error.candidates }
    : { 错误: `错误：${error.message}` };
  if (error?.code) payload.代码 = error.code;
  if (error?.hint) payload.提示 = error.hint;
  return { isError: true, content: [{ type: 'text', text: JSON.stringify(payload) }] };
};
const wrap = (fn) => async (args) => {
  try { return await fn(args); } catch (err) { return fail(err); }
};
const resolve = (args) => {
  const session = findSession(sessions, args.session);
  if (!session) throw new Error(`未知会话：${maskText(args.session)}`);
  return session;
};

// 本机系统弹窗（Windows 为浏览器 HTML 弹窗，macOS/Linux 为系统原生确认框）：
// 客户端不弹窗时的本机兜底，用户点「授权执行 / 允许」才执行。
// 返回 null 表示本机无法弹窗（无桌面环境 / 程序缺失 / 被环境变量关闭），调用方继续走对话授权。
async function askNativeDialog({ action, purpose, detail }) {
  const timeoutMs = Number(process.env.MOBAXTERM_DIALOG_TIMEOUT_MS) || 60000;
  const r = await showNativeConfirm({
    title: 'MobaXterm MCP 授权确认',
    timeoutMs,
    action,
    purpose,
    detail,
  });
  process.stderr.write(`本机弹窗结果：${r.result}${r.reason ? `（${r.reason}）` : ''}\n`);
  if (r.result === 'approve') {
    process.stderr.write(`用户已通过本机弹窗授权：${action}\n`);
    return { approved: true, source: '本地弹窗' };
  }
  if (r.result === 'deny') return { approved: false, message: '用户在本机弹窗中拒绝，操作未执行。' };
  if (r.result === 'timeout') {
    return { approved: false, message: `本机弹窗 ${Math.round(timeoutMs / 1000)} 秒内未选择，视为未授权。请用户确认后带 userApproved=true 重试。` };
  }
  return null;
}

// 需授权操作的确认流程：
// 1) 调用方已带 userApproved=true（用户已在对话中明确同意）→ 直接执行；
// 2) 客户端支持 MCP elicitation 且未禁用（MOBAXTERM_ELICIT != off）时，先走 MCP 授权弹窗；
// 3) 客户端不支持 elicitation，或声明支持却立即返回 cancel（无弹窗界面的客户端）→ 本机系统弹窗兜底；
// 4) 以上都不可用 → 返回“需要授权”，引导用户在对话中确认后带 userApproved=true 重试。
// purpose 是给用户看的中文用途说明（这个命令/操作是干什么的），会显示在授权弹窗里。
async function authorizeAction({ action, purpose, detail, userApproved }) {
  if (userApproved === true) {
    process.stderr.write(`用户已在对话中授权：${action}\n`);
    return { approved: true, source: 'userApproved' };
  }
  const messageLines = ['是否授权执行？', action];
  if (purpose) messageLines.push(`用途：${purpose}`);
  if (detail) messageLines.push(detail);
  const message = messageLines.join('\n');
  const elicitDisabled = /^(0|off|false|no)$/i.test(String(process.env.MOBAXTERM_ELICIT || '').trim());
  let caps;
  try { caps = server.server.getClientCapabilities?.(); } catch { caps = undefined; }
  if (!elicitDisabled && caps?.elicitation && typeof server.server.elicitInput === 'function') {
    let res = null;
    let elapsed = 0;
    try {
      // 直接发原始 elicitation/create 请求（而不是 elicitInput）：部分客户端会把
      // boolean 勾选回传成 "Yes"/"No" 字符串，SDK 内置的 schema 校验会把它判为非法并丢弃结果。
      const startedAt = Date.now();
      res = await server.server.request(
        {
          method: 'elicitation/create',
          params: {
            mode: 'form',
            message,
            requestedSchema: {
              type: 'object',
              properties: {
                authorize: {
                  type: 'boolean',
                  title: '授权执行',
                  description: '选 Yes 后 Accept；否则不执行',
                  default: false,
                },
              },
              required: ['authorize'],
            },
          },
        },
        ElicitResultSchema,
      );
      elapsed = Date.now() - startedAt;
    } catch (err) {
      process.stderr.write(`弹窗授权请求失败，改走本机弹窗/对话授权兜底：${err.message}\n`);
      res = null; // 声明支持但实际调用失败 → 走兜底流程
    }
    if (res) {
      // 不同客户端对 boolean 字段的回传形式不完全一致：可能为 true、1 或 "Yes"/"true" 等字符串
      const raw = res.content?.authorize;
      const affirmative = raw === true || raw === 1
        || (typeof raw === 'string' && ['true', 'yes', 'y', '1', '是'].includes(raw.trim().toLowerCase()));
      process.stderr.write(`弹窗授权结果：action=${res.action}, authorize=${JSON.stringify(raw)}, 耗时=${elapsed}ms\n`);
      const approved = res.action === 'accept' && affirmative;
      if (approved) {
        process.stderr.write(`用户已通过弹窗授权：${action}\n`);
        return { approved: true, source: 'elicit弹窗' };
      }
      // 立即返回 cancel（<800ms）说明该客户端没有弹窗界面，只是自动回了个取消 → 改走本机系统弹窗
      if (res.action === 'cancel' && elapsed < 800) {
        const native = await askNativeDialog({ action, purpose, detail });
        if (native) return native;
      }
      const hint = '请用户明确同意后带 userApproved=true 重试。';
      return {
        approved: false,
        message: res.action === 'cancel' ? `未获得授权，未执行。${hint}` : `用户未授权，未执行。${hint}`,
      };
    }
  }
  const native = await askNativeDialog({ action, purpose, detail });
  if (native) return native;
  return {
    approved: false,
    message: '非只读操作，需用户授权。请说明操作与原因，用户同意后带 userApproved=true 重试。',
  };
}

server.registerTool('list_sessions', {
  title: '列出 MobaXterm 会话',
  description: '列出 MobaXterm 会话，支持多条件筛选（子串匹配，端口精确）。主机与用户名默认遮蔽，仅 reveal=true 且服务端允许时明文。默认紧凑文本每行一条（id | 组/名 | 协议:端口），format=json 返回结构化。',
  inputSchema: z.object({
    group: z.string().optional().describe('分组子串（不区分大小写）'),
    protocol: z.string().optional().describe('协议，如 ssh'),
    query: z.string().optional().describe('名称子串'),
    host: z.string().optional().describe('主机子串（仅筛选，输出仍遮蔽）'),
    username: z.string().optional().describe('用户名子串（仅筛选，输出遮蔽）'),
    port: z.number().int().optional().describe('端口精确匹配'),
    reveal: z.boolean().optional().describe('服务端允许时显示明文主机/用户名'),
    format: z.enum(['text', 'json']).optional().describe('输出格式：text（默认，紧凑省 token）或 json'),
  }),
}, wrap((args) => {
  const reveal = Boolean(args.reveal && config.reveal);
  const filtered = filterSessions(sessions, args);
  if (args.format === 'json') {
    return ok({ 数量: filtered.length, 已显示明文: reveal, 会话: filtered.map((s) => publicSession(s, reveal)) });
  }
  const items = filtered.map((s) => {
    const p = publicSession(s, reveal);
    const group = p.group === '/' ? '' : `${p.group}/`;
    const head = `${p.id} | ${group}${p.name} | ${p.protocol}:${p.port}`;
    if (reveal) return `${head} | ${p.username || '-'}@${p.host || '-'}`;
    return `${head} | 用户名:${p.username ? '有' : '无'}`;
  });
  // 非 SSH 会话（RDP/Telnet/SFTP 等）只能查看，SSH 类工具无法连接，直接标注避免误用
  const nonSsh = filtered.filter((s) => s.protocol !== 'ssh').length;
  const notice = nonSsh > 0 ? `注意: ${nonSsh} 个非ssh会话（rdp/telnet 等）仅可查看，ssh_exec/ssh_task 等工具无法连接` : null;
  const text = [
    `数量: ${filtered.length} | 已显示明文: ${reveal}`,
    ...(items.length ? items : ['（无匹配会话）']),
    ...(notice ? [notice] : []),
  ].join('\n');
  return { content: [{ type: 'text', text }] };
}));

server.registerTool('get_session', {
  title: '获取会话详情',
  description: '按 id、名称或「组/名」获取单个会话，敏感字段默认遮蔽。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称或「组/名」'),
    reveal: z.boolean().optional().describe('服务端允许时显示明文'),
  }),
}, wrap((args) => {
  const session = resolve(args);
  const reveal = Boolean(args.reveal && config.reveal);
  return ok(publicSession(session, reveal));
}));

server.registerTool('ssh_test', {
  title: '测试 SSH 连接',
  description: '测试 SSH 连接并立即断开，仅返回延迟。',
  inputSchema: z.object({ session: z.string().describe('会话 id、名称或「组/名」') }),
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
  description: '经 SSH 在会话上执行命令。只读白名单命令直接执行；其余命令（含未知/多行/命令替换）需用户授权；危险命令永久拒绝。默认 30 秒超时、输出上限 32KB（timeoutMs/maxBytes 可调）。长任务传 background=true 在远端后台运行（nohup，不受超时限制），立即返回任务 id，用 ssh_task 查询。输出默认遮蔽，reveal=true 显示明文。执行记录写入本地审计日志。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称或「组/名」'),
    command: z.string().describe('单行命令（交互式命令不适用；后台模式可执行长任务）'),
    timeoutMs: z.number().int().optional().describe('超时毫秒（1000-600000，默认 30000）'),
    maxBytes: z.number().int().optional().describe('stdout/stderr 各自上限字节（1024-10485760，默认 32768）'),
    background: z.boolean().optional().describe('true 时后台执行（远端 nohup，不受 timeoutMs 限制），立即返回任务 id'),
    pty: z.boolean().optional().describe('true 时申请伪终端（强制 TTY 的命令可用）；stderr 并入 stdout'),
    reveal: z.boolean().optional().describe('显示未遮蔽输出'),
    userApproved: z.boolean().optional().describe('仅用户已明确同意时传 true；未同意不要传'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  const background = args.background === true;

  const verdict = classifyCommand(args.command);
  const auditBase = {
    工具: 'ssh_exec',
    会话: auditSession(session),
    命令: sanitizeAuditText(args.command, maskText),
    分级: verdict.level,
    原因: verdict.reasons,
    后台: background,
  };

  if (verdict.level === 'deny') {
    appendAudit({ ...auditBase, 决策: '拒绝', 授权来源: '策略' });
    throw new Error(`已拒绝执行危险命令（${verdict.reasons.join('；')}），此类命令永不允许执行。`);
  }
  let approvalSource = '只读白名单';
  if (verdict.level === 'confirm') {
    const auth = await authorizeAction({
      action: `会话「${session.name}」执行命令${background ? '（后台运行，MCP 会话结束后仍会继续）' : ''}`,
      purpose: explainCommand(args.command),
      detail: `命令：${args.command}\n原因：${verdict.reasons.join('；')}`,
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

  const timeoutMs = clampNumber(args.timeoutMs, 1000, 600000, config.timeoutMs);
  const maxOutputBytes = clampNumber(args.maxBytes, 1024, 10 * 1024 * 1024, config.maxOutputBytes);
  const usePty = args.pty === true;

  // 后台执行：nohup + 远端输出文件，立即返回任务 id（用 ssh_task 查询）
  if (background) {
    const taskId = newTaskId();
    const started = Date.now();
    let client;
    try {
      client = await pool.get(session, config);
      const result = await exec(client, buildStartCommand(taskId, args.command), { ...config, timeoutMs });
      const pid = (String(result.stdout).match(/PID=(\d+)/) || [])[1] || null;
      appendAudit({
        ...auditBase,
        决策: '已启动后台任务',
        授权来源: approvalSource,
        任务Id: taskId,
        远端PID: pid,
        耗时毫秒: Date.now() - started,
      });
      return ok({
        已启动: true,
        后台: true,
        任务Id: taskId,
        远端PID: pid,
        提示: '用 ssh_task（action=status/output）查询进度与输出；action=kill 可终止。任务输出保存在远端 ~/.mobaxterm-mcp-tasks/。',
      });
    } catch (err) {
      if (client) pool.invalidate(session.id);
      appendAudit({ ...auditBase, 决策: '执行失败', 授权来源: approvalSource, 错误: err.message, 耗时毫秒: Date.now() - started });
      throw err;
    }
  }

  const started = Date.now();
  let client;
  try {
    client = await pool.get(session, config);
    const result = await exec(client, args.command, { ...config, timeoutMs, maxOutputBytes, pty: usePty });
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
    return ok(result.truncated
      ? { ...out, 提示: '输出已截断，可传更大的 maxBytes（最大 10485760）' }
      : out);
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
  description: '上传本地文件或目录到远程（目录递归，写操作需授权）。本地路径须在允许目录内（MOBAXTERM_LOCAL_ROOTS，默认当前工作目录）。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称或「组/名」'),
    localPath: z.string().describe('本地路径（须在允许目录内）'),
    remotePath: z.string().describe('远程目标路径'),
    resume: z.boolean().optional().describe('断点续传，默认 true'),
    userApproved: z.boolean().optional().describe('仅用户已明确同意时传 true；未同意不要传'),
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
    action: `会话「${session.name}」上传文件`,
    purpose: explainUpload(args.localPath, args.remotePath),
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
  description: '下载远程文件或目录到允许目录内的本地路径（目录递归，只读远端）。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称或「组/名」'),
    remotePath: z.string().describe('远程路径'),
    localPath: z.string().describe('本地保存路径（须在允许目录内）'),
    resume: z.boolean().optional().describe('断点续传，默认 true'),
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
  description: '列出远程目录（只读，无需授权）。仅返回名称/类型/大小/修改时间，不读文件内容。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称或「组/名」'),
    path: z.string().optional().describe('远程目录，默认 "."（家目录）'),
    limit: z.number().int().optional().describe('最多返回条数（默认 200，最大 5000）'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  let client;
  try {
    client = await pool.get(session, config);
    const r = await listRemote(client, args.path || '.', args.limit);
    if (r.已截断) r.提示 = `仅返回前 ${r.条目.length} 条，可传更大的 limit（最大 5000）`;
    return ok(r);
  } catch (err) {
    if (client) pool.invalidate(session.id);
    throw err;
  }
}));

server.registerTool('ssh_batch_exec', {
  title: '批量执行远程命令',
  description: '在多台会话并发执行同一命令并汇总。分级同 ssh_exec：只读白名单直接执行；其余一次授权覆盖全部目标；危险命令拒绝。sessions 省略则对全部 SSH 会话执行。',
  inputSchema: z.object({
    sessions: z.array(z.string()).optional().describe('目标会话列表（id/名称/「组/名」）；省略=全部 SSH 会话'),
    command: z.string().describe('单行命令（所有目标相同）'),
    concurrency: z.number().int().optional().describe('并发数（1-16，默认 4）'),
    timeoutMs: z.number().int().optional().describe('单台超时毫秒（1000-600000，默认 30000）'),
    maxBytes: z.number().int().optional().describe('单台 stdout/stderr 各自上限字节（1024-10485760，默认 32768）'),
    reveal: z.boolean().optional().describe('显示未遮蔽输出'),
    userApproved: z.boolean().optional().describe('仅用户已明确同意时传 true；未同意不要传'),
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
      action: `${targets.length} 个会话批量执行命令`,
      purpose: explainCommand(args.command),
      detail: `目标：${targets.map((s) => s.name).join('、')}\n命令：${args.command}\n原因：${verdict.reasons.join('；')}`,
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
  description: 'SSH 端口转发。start 建立隧道：local 等价 -L（本机 127.0.0.1:localPort → remoteHost:remotePort）；remote 等价 -R（远端 127.0.0.1:remotePort → 本机 localHost:localPort，仅回环）；dynamic 等价 -D（本地 SOCKS5 服务端，按客户端请求目标经会话出站，需 SOCKS5 客户端连接）。可用 preset 指定 MobaXterm.ini [PortForwarding] 规则（名称或 id），自动匹配会话与端口。建立需授权；list/stop 管理隧道。',
  inputSchema: z.object({
    action: z.enum(['start', 'list', 'stop']).describe('start 建立 / list 查看 / stop 停止'),
    direction: z.enum(['local', 'remote', 'dynamic']).optional().describe('转发方向：local（默认，-L）/ remote（-R）/ dynamic（-D，SOCKS5）'),
    preset: z.string().optional().describe('ini [PortForwarding] 预设名称或 id（start 用，自动补全会话与端口）'),
    session: z.string().optional().describe('会话 id/名称/「组/名」；用 preset 时可省'),
    localPort: z.number().int().optional().describe('local/dynamic：本机监听端口（0/省略=自动分配）；remote：本机目标端口（必填）'),
    localHost: z.string().optional().describe('仅 remote：本机目标主机，默认 127.0.0.1'),
    remoteHost: z.string().optional().describe('仅 local：远端目标主机，默认 127.0.0.1'),
    remoteBindHost: z.string().optional().describe('仅 remote：远端监听地址，默认 127.0.0.1（只允许回环）'),
    remotePort: z.number().int().optional().describe('local：远端目标端口；remote：远端监听端口（均必填）'),
    id: z.string().optional().describe('stop 的隧道 id；省略=停止全部'),
    reveal: z.boolean().optional().describe('list 时服务端允许则显示明文'),
    userApproved: z.boolean().optional().describe('仅用户已明确同意时传 true；未同意不要传'),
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
  } else if (direction === 'dynamic') {
    // SOCKS5 动态转发：无需远端目标参数
  } else if (remotePort == null) {
    throw new Error('本地转发（local）必须提供 remotePort（远端目标端口）');
  }

  const localPortShown = localPort == null ? 0 : localPort;
  const detail = direction === 'remote'
    ? `远程转发 -R\n远端监听：${remoteBindHost || '127.0.0.1'}:${remotePort}\n本地目标：${localHost || '127.0.0.1'}:${localPort}`
    : direction === 'dynamic'
      ? `SOCKS5 动态转发 -D\n本地监听：127.0.0.1:${localPortShown}\n按客户端请求目标经本会话出站`
      : `本地转发 -L\n本地监听：127.0.0.1:${localPortShown}\n远端目标：${remoteHost || '127.0.0.1'}:${remotePort}`;
  const purpose = direction === 'remote'
    ? '建立远程端口转发：远端主机访问该监听端口时，流量经 SSH 会话转发到你本机的目标端口'
    : direction === 'dynamic'
      ? '建立 SOCKS5 代理：本机应用可通过该本地端口经服务器转发网络请求'
      : '建立本地端口转发：访问本机监听端口等同于经该服务器访问远端目标服务';
  const auth = await authorizeAction({
    action: `会话「${session.name}」建立端口转发${presetName ? `（${presetName}）` : ''}`,
    purpose,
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
    : direction === 'dynamic'
      ? await forwarder.start({
          direction: 'dynamic', session, config,
          localHost: '127.0.0.1', localPort: localPortShown,
        })
      : await forwarder.start({
          direction: 'local', session, config,
          localHost: '127.0.0.1', localPort: localPortShown,
          remoteHost: remoteHost || '127.0.0.1', remotePort,
        });
  appendAudit({
    工具: 'ssh_forward', 会话: auditSession(session),
    命令: `forward ${meta.方向} ${meta.方向 === 'remote' ? `${meta.远端监听} -> ${meta.本地目标}` : `${meta.本地监听}（隧道 ${meta.id}）`}`,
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

server.registerTool('ssh_task', {
  title: '管理远程后台任务',
  description: '查询 / 取输出 / 终止由 ssh_exec(background=true) 启动的远程后台任务。任务文件保存在远端 ~/.mobaxterm-mcp-tasks/，服务重启不影响。status 查状态、output 取输出、kill 终止（需授权）、list 列出全部任务。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称或「组/名」'),
    action: z.enum(['status', 'output', 'kill', 'list']).describe('操作类型'),
    taskId: z.string().optional().describe('任务 id（list 时可省略）'),
    maxBytes: z.number().int().optional().describe('action=output 时从尾部取多少字节（1024-10485760，默认 32768）'),
    stream: z.enum(['out', 'err']).optional().describe('action=output 时取 stdout（默认）还是 stderr'),
    userApproved: z.boolean().optional().describe('仅 action=kill 且用户已明确同意时传 true'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  const { action } = args;

  if (action === 'kill') {
    if (!args.taskId) throw new Error('action=kill 需要提供 taskId');
    const auth = await authorizeAction({
      action: `会话「${session.name}」终止后台任务 ${args.taskId}`,
      purpose: '终止之前通过 ssh_exec(background=true) 启动的远端后台任务进程',
      detail: `将向远端进程发送 TERM（必要时 KILL）信号`,
      userApproved: args.userApproved === true,
    });
    if (!auth.approved) {
      appendAudit({ 工具: 'ssh_task', 会话: auditSession(session), 任务Id: args.taskId, 决策: '未授权-未执行' });
      return ok({ 已执行: false, 需要授权: true, 说明: auth.message });
    }
    const client = await pool.get(session, config);
    const result = await exec(client, buildKillCommand(args.taskId), { ...config });
    const parsed = parseKill(result.stdout);
    appendAudit({ 工具: 'ssh_task', 会话: auditSession(session), 任务Id: args.taskId, 决策: '已执行', 结果: parsed.已终止, 授权来源: auth.source || '用户授权' });
    return ok({ ...parsed, 任务Id: args.taskId });
  }

  const commandMap = {
    status: args.taskId ? buildStatusCommand(args.taskId) : null,
    output: args.taskId ? buildOutputCommand(args.taskId, args.maxBytes, args.stream) : null,
    list: buildListCommand(),
  };
  const command = commandMap[action];
  if (!command) throw new Error(`action=${action} 需要提供 taskId`);

  const client = await pool.get(session, config);
  const result = await exec(client, command, { ...config });
  if (action === 'status') return ok({ 任务Id: args.taskId, ...parseStatus(result.stdout) });
  if (action === 'list') return ok({ 数量: parseList(result.stdout).length, 任务: parseList(result.stdout) });
  // output：文本原样返回（受 maxBytes 截取），并附状态便于判断任务是否还在写
  const status = await exec(client, buildStatusCommand(args.taskId), { ...config });
  return ok({
    任务Id: args.taskId,
    ...parseStatus(status.stdout),
    流: args.stream === 'err' ? 'stderr' : 'stdout',
    内容: String(result.stdout),
    已截取字节: result.truncated ? Number(args.maxBytes) || 32768 : undefined,
  });
}));

server.registerTool('ssh_close', {
  title: '关闭复用的 SSH 连接',
  description: '关闭连接池中的复用 SSH 连接（省略 session 则全部关闭）。池默认保留 4 条、空闲 5 分钟回收。',
  inputSchema: z.object({
    session: z.string().optional().describe('会话 id/名称/「组/名」；省略=全部'),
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
  description: '查看本地审计日志最近记录（命令已脱敏，不含密码）；action=prune 可清理旧记录，仅保留最近 keep 条。',
  inputSchema: z.object({
    limit: z.number().int().optional().describe('最近条数（默认 20，上限 500）'),
    decision: z.string().optional().describe('按决策过滤：已执行 / 未授权-未执行 / 拒绝 / 执行失败'),
    action: z.enum(['tail', 'prune']).optional().describe('tail（默认）查看；prune 清理旧记录只保留最近 keep 条'),
    keep: z.number().int().optional().describe('action=prune 时保留最近多少条（默认 1000，上限 100000）'),
  }),
}, wrap((args) => {
  if (args.action === 'prune') {
    const result = pruneAudit({ keep: args.keep });
    appendAudit({ 工具: 'audit_tail', 决策: '已执行', 说明: `审计清理：删除 ${result.已删除} 条` });
    return ok(result);
  }
  return ok(tailAudit({ limit: args.limit, decision: args.decision }));
}));

server.registerTool('credential_status', {
  title: '检查凭证状态',
  description: '首次使用先调用：检查是否需要主密码、是否已配置、可解密会话密码数，不显示明文。',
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
  description: '设置 MobaXterm 主密码：先本地校验，再强加密写入凭据文件。仅本机、不上传、不写日志。',
  inputSchema: z.object({
    masterPassword: z.string().optional().describe('MobaXterm 主密码（加密保存，不回显）'),
    force: z.boolean().optional().describe('已配置时覆盖，默认 false'),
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
  description: '修改 MobaXterm 会话后重新读取 ini。',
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
