#!/usr/bin/env node
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import iconv from 'iconv-lite';
import { HELP_TEXT, discoverIni, loadConfig } from './config.js';
import { findSession, loadSessions, maskText, publicSession } from './sessions.js';
import { connect, download, exec, upload } from './ssh.js';
import { loadMasterPassword, loadDecryptedPasswords, passwordForSession } from './credentials.js';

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
process.stderr.write(`已从 ${maskText(iniPath)} 加载 ${sessions.length} 个会话\n`);

// 若提供了主密码，则在本地从 MobaXterm 加密存储构建「会话 -> 密码」映射（仅内存，不落盘、不上传）
const masterPassword = loadMasterPassword();
const decodedPasswords = loadDecryptedPasswords(iniPath, masterPassword, (buf) => iconv.decode(buf, 'gbk'));
config.sessionPasswords = {
  get(session) { return passwordForSession(session, decodedPasswords); },
  size: decodedPasswords.size,
};
if (masterPassword) {
  process.stderr.write(`本地解密出 ${decodedPasswords.size} 条会话密码（仅内存使用）\n`);
} else {
  process.stderr.write('未提供主密码，将使用通用凭证方式（私钥 / agent / 密码）\n');
}

const server = new McpServer({
  name: 'mobaxterm-mcp',
  version: '1.0.0',
});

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

server.registerTool('list_sessions', {
  title: '列出 MobaXterm 会话',
  description: '列出 MobaXterm.ini 中的会话。主机与用户名默认遮蔽，仅当 reveal=true 且服务端允许时才显示明文。',
  inputSchema: z.object({
    group: z.string().optional().describe('按分组筛选（子串匹配，不区分大小写）'),
    protocol: z.string().optional().describe('按协议筛选，例如 ssh'),
    query: z.string().optional().describe('按会话名称搜索'),
    reveal: z.boolean().optional().describe('仅在服务端允许时显示未遮蔽的主机/用户名'),
  }),
}, wrap((args) => {
  const reveal = Boolean(args.reveal && config.reveal);
  const needle = (args.query || '').toLowerCase();
  const groupNeedle = (args.group || '').toLowerCase();
  const filtered = sessions.filter((s) =>
    (!args.protocol || s.protocol === args.protocol.toLowerCase()) &&
    (!groupNeedle || s.group.toLowerCase().includes(groupNeedle)) &&
    (!needle || s.name.toLowerCase().includes(needle))
  );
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

server.registerTool('ssh_exec', {
  title: '执行远程命令',
  description: '在 MobaXterm 会话上通过 SSH 执行命令。输出默认遮蔽，除非 reveal=true。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    command: z.string().describe('要在远程主机执行的命令'),
    reveal: z.boolean().optional(),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`会话协议为 ${session.protocol}，不是 ssh`);
  const client = await connect(session, config);
  try {
    const result = await exec(client, args.command, config);
    const reveal = Boolean(args.reveal && config.reveal);
    return ok({
      ...result,
      stdout: reveal ? result.stdout : maskText(result.stdout),
      stderr: reveal ? result.stderr : maskText(result.stderr),
      reveal,
    });
  } finally {
    client.end();
  }
}));

server.registerTool('ssh_upload', {
  title: '通过 SFTP 上传文件',
  description: '把本地文件上传到远程会话。本地路径必须在允许的目录范围内。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    localPath: z.string().describe('本地文件路径（须在允许目录内）'),
    remotePath: z.string().describe('远程目标路径'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  const client = await connect(session, config);
  try {
    return ok(await upload(client, session, args.localPath, args.remotePath, config));
  } finally {
    client.end();
  }
}));

server.registerTool('ssh_download', {
  title: '通过 SFTP 下载文件',
  description: '把远程文件下载到允许目录内的本地路径。',
  inputSchema: z.object({
    session: z.string().describe('会话 id、名称，或「分组/名称」'),
    remotePath: z.string().describe('远程文件路径'),
    localPath: z.string().describe('本地保存路径（须在允许目录内）'),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  const client = await connect(session, config);
  try {
    return ok(await download(client, session, args.remotePath, args.localPath, config));
  } finally {
    client.end();
  }
}));

server.registerTool('reload_sessions', {
  title: '重新加载会话',
  description: '在 MobaXterm 中修改会话后，重新读取 MobaXterm.ini。',
}, wrap(() => {
  sessions = loadSessions(iniPath);
  return ok({ 数量: sessions.length });
}));

process.on('SIGINT', () => { server.close().finally(() => process.exit(0)); });
process.on('SIGTERM', () => { server.close().finally(() => process.exit(0)); });

await server.connect(new StdioServerTransport());
