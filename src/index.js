#!/usr/bin/env node
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { HELP_TEXT, discoverIni, loadConfig } from './config.js';
import { findSession, loadSessions, maskText, publicSession } from './sessions.js';
import { connect, download, exec, upload } from './ssh.js';

const config = loadConfig(process.argv.slice(2));
if (config.help) {
  process.stderr.write(HELP_TEXT);
  process.exit(0);
}

const iniPath = config.iniPath || discoverIni(config.searchPaths);
if (!iniPath) {
  process.stderr.write('MobaXterm.ini not found. Use --ini <path> or set MOBAXTERM_INI_PATH.\n');
  process.exit(1);
}

let sessions = loadSessions(iniPath);
process.stderr.write(`Loaded ${sessions.length} sessions from ${maskText(iniPath)}\n`);

const server = new McpServer({
  name: 'mobaxterm-mcp',
  version: '1.0.0',
});

const ok = (data) => ({ content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] });
const fail = (error) => {
  const payload = error?.candidates
    ? { error: error.message, candidates: error.candidates }
    : { error: `Error: ${error.message}` };
  if (error?.code) payload.code = error.code;
  if (error?.hint) payload.hint = error.hint;
  return { isError: true, content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }] };
};
const wrap = (fn) => async (args) => {
  try { return await fn(args); } catch (err) { return fail(err); }
};
const resolve = (args) => {
  const session = findSession(sessions, args.session);
  if (!session) throw new Error(`Unknown session: ${maskText(args.session)}`);
  return session;
};

server.registerTool('list_sessions', {
  title: 'List MobaXterm sessions',
  description: 'List sessions from MobaXterm.ini. Hosts and usernames are masked unless reveal=true.',
  inputSchema: z.object({
    group: z.string().optional().describe('Filter by group (substring, case-insensitive)'),
    protocol: z.string().optional().describe('Filter by protocol, e.g. ssh'),
    query: z.string().optional().describe('Search session name'),
    reveal: z.boolean().optional().describe('Show unmasked host/user only if server allows reveal'),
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
  return ok({ count: filtered.length, reveal, sessions: filtered.map((s) => publicSession(s, reveal)) });
}));

server.registerTool('get_session', {
  title: 'Get session details',
  description: 'Get one session by id, name, or group/name. Sensitive fields masked by default.',
  inputSchema: z.object({
    session: z.string().describe('Session id, name, or group/name'),
    reveal: z.boolean().optional(),
  }),
}, wrap((args) => {
  const session = resolve(args);
  const reveal = Boolean(args.reveal && config.reveal);
  return ok(publicSession(session, reveal));
}));

server.registerTool('ssh_test', {
  title: 'Test SSH connection',
  description: 'Connect to a session and close immediately. Returns only connectivity and latency.',
  inputSchema: z.object({ session: z.string() }),
}, wrap(async (args) => {
  const session = resolve(args);
  const started = Date.now();
  const client = await connect(session, config);
  client.end();
  return ok({ ok: true, latencyMs: Date.now() - started, protocol: session.protocol });
}));

server.registerTool('ssh_exec', {
  title: 'Execute remote command',
  description: 'Run a command over SSH on a MobaXterm session. Output is masked by default unless reveal=true.',
  inputSchema: z.object({
    session: z.string(),
    command: z.string().describe('Command to execute on the remote host'),
    reveal: z.boolean().optional(),
  }),
}, wrap(async (args) => {
  const session = resolve(args);
  if (session.protocol !== 'ssh') throw new Error(`Session protocol is ${session.protocol}, not ssh`);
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
  title: 'Upload file over SFTP',
  description: 'Upload a local file to the remote session. Local path must be inside allowed roots.',
  inputSchema: z.object({
    session: z.string(),
    localPath: z.string(),
    remotePath: z.string(),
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
  title: 'Download file over SFTP',
  description: 'Download a remote file to a local path inside allowed roots.',
  inputSchema: z.object({
    session: z.string(),
    remotePath: z.string(),
    localPath: z.string(),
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
  title: 'Reload sessions',
  description: 'Re-read MobaXterm.ini after sessions change in MobaXterm.',
}, wrap(() => {
  sessions = loadSessions(iniPath);
  return ok({ count: sessions.length });
}));

process.on('SIGINT', () => { server.close().finally(() => process.exit(0)); });
process.on('SIGTERM', () => { server.close().finally(() => process.exit(0)); });

await server.connect(new StdioServerTransport());
