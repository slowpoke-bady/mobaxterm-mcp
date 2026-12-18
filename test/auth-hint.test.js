import assert from 'node:assert/strict';
import test from 'node:test';
import { AUTH_HINT } from '../src/ssh.js';

test('auth hint guides user to save password in MobaXterm and configure MCP credentials', () => {
  assert.match(AUTH_HINT, /MobaXterm/);
  assert.match(AUTH_HINT, /保存密码/);
  for (const key of ['MOBAXTERM_SSH_KEY', 'SSH_AUTH_SOCK', 'MOBAXTERM_SSH_PASSWORD']) {
    assert.ok(AUTH_HINT.includes(key), `missing credential path ${key}`);
  }
});
