import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

function writeMockIni() {
  const file = path.join(os.tmpdir(), `mobaxterm-mcp-test-${process.pid}.ini`);
  fs.writeFileSync(file, [
    '[Bookmarks]',
    'SubRep=',
    'ImgNum=1',
    'web=#99#99%203.0.113.10%22%root%%x',
    '',
    '[Bookmarks_1]',
    'SubRep=test-group',
    'ImgNum=1',
    'db=#99#99%198.51.100.20%22%alice%%x',
    '',
  ].join('\n'));
  return file;
}

test('MCP server lists tools and calls list_sessions with masked fields', async () => {
  const ini = writeMockIni();
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.resolve('src/index.js'), '--ini', ini],
    cwd: process.cwd(),
    env: { ...process.env, MOBAXTERM_REVEAL_SENSITIVE: 'false' },
    stderr: 'pipe',
  });
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  try {
    await client.connect(transport);
    const tools = await client.listTools();
    const names = tools.tools.map((t) => t.name);
    for (const name of ['list_sessions', 'get_session', 'ssh_test', 'ssh_exec', 'ssh_upload', 'ssh_download', 'reload_sessions']) {
      assert.ok(names.includes(name), `missing tool ${name}`);
    }

    const result = await client.callTool({ name: 'list_sessions', arguments: {} });
    const text = result.content[0].text;
    assert.ok(text.startsWith('数量: 2 | 已显示明文: false'), `unexpected header: ${text}`);
    assert.equal(text.trim().split('\n').length, 3, 'header + 2 lines');
    assert.ok(!text.includes('203.0.113.10'));
    assert.ok(!text.includes('198.51.100.20'));
    assert.ok(text.includes('| web | ssh:22 | 用户名:有'));
    assert.ok(text.includes('| test-group/db | ssh:22 | 用户名:有'));

    const jsonResult = await client.callTool({ name: 'list_sessions', arguments: { format: 'json' } });
    const payload = JSON.parse(jsonResult.content[0].text);
    assert.equal(payload.数量, 2);
    assert.equal(payload.已显示明文, false);
    assert.ok(payload.会话.every((s) => !('host' in s)));
    assert.ok(payload.会话.every((s) => !JSON.stringify(s).includes('203.0.113.10')));
  } finally {
    await client.close();
    fs.unlinkSync(ini);
  }
});
