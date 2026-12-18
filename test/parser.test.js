import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import iconv from 'iconv-lite';
import { decodeIni, findSession, loadSessions, publicSession } from '../src/sessions.js';

const MOCK = `[Misc]
x=1

[Bookmarks]
SubRep=
ImgNum=1
prod-web=#99#99%192.0.2.10%22%root%%x

[Bookmarks_1]
SubRep=demo\\test-env
ImgNum=2
app=#99#99%192.0.2.20%22%alice%%x
prod-web=#99#99%192.0.2.99%22%example-corp%%x
`;

test('parses GBK ini, group paths, and duplicate names with unique ids', () => {
  const file = path.join(os.tmpdir(), `moba-mock-${process.pid}.ini`);
  fs.writeFileSync(file, iconv.encode(MOCK, 'gbk'));
  try {
    const sessions = loadSessions(file);
    assert.equal(sessions.length, 3);
    assert.equal(new Set(sessions.map((s) => s.id)).size, 3);
    assert.equal(sessions.filter((s) => s.group === 'demo\\test-env').length, 2);
    assert.ok(sessions.every((s) => s.protocol === 'ssh'));
  } finally {
    fs.unlinkSync(file);
  }
});

test('masks host, username, and IP in session names by default', () => {
  const session = {
    id: 'm1', name: '192.0.2.8', group: 'demo', host: '192.0.2.8',
    port: 22, username: 'root', protocol: 'ssh',
  };
  const safe = publicSession(session, false);
  assert.equal(safe.host, undefined);
  assert.equal(safe.username, '***');
  assert.ok(!JSON.stringify(safe).includes('192.0.2.8'));
  assert.equal(publicSession(session, true).host, '192.0.2.8');
});

test('findSession resolves by id and rejects ambiguous name', () => {
  const sessions = [
    { id: 'a', name: 'dup', group: 'g1', host: 'h1', port: 22, username: 'u1', protocol: 'ssh' },
    { id: 'b', name: 'dup', group: 'g2', host: 'h2', port: 22, username: 'u2', protocol: 'ssh' },
  ];
  assert.equal(findSession(sessions, 'a').host, 'h1');
  assert.throws(() => findSession(sessions, 'dup'), /Ambiguous/);
});
