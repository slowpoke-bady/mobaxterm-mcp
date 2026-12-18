import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { loadDecryptedPasswords, passwordForSession } from '../src/credentials.js';

function encrypt(masterPassword, plain) {
  const key = crypto.createHash('sha512').update(Buffer.from(masterPassword, 'utf8')).digest().subarray(0, 32);
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null);
  ecb.setAutoPadding(false);
  const iv = Buffer.concat([ecb.update(Buffer.alloc(16)), ecb.final()]);
  const c = crypto.createCipheriv('aes-256-cfb8', key, iv);
  return '_@' + Buffer.concat([c.update(Buffer.from(plain, 'utf8')), c.final()]).toString('base64');
}

test('decrypts MobaXterm Passwords section and matches sessions by user@host', () => {
  const ini = path.join(os.tmpdir(), `moba-cred-${process.pid}.ini`);
  const master = 'test-master';
  fs.writeFileSync(ini, [
    '[Misc]', 'SessionP=131616262614', '',
    '[Passwords]',
    `alice@192.0.2.10=${encrypt(master, 's3cret')}`,
    `ssh22:bob@192.0.2.20=${encrypt(master, 'p@ss')}`,
    '',
  ].join('\n'));
  try {
    const map = loadDecryptedPasswords(ini, master, (b) => b.toString('utf8'));
    assert.equal(map.get('alice@192.0.2.10'), 's3cret');
    assert.equal(map.get('ssh22:bob@192.0.2.20'), 'p@ss');
    assert.equal(passwordForSession({ username: 'alice', host: '192.0.2.10', port: '22' }, map), 's3cret');
    assert.equal(passwordForSession({ username: 'bob', host: '192.0.2.20', port: '22' }, map), 'p@ss');
    assert.equal(passwordForSession({ username: 'carol', host: '192.0.2.99', port: '22' }, map), null);
  } finally {
    fs.unlinkSync(ini);
  }
});

test('no master password returns empty map (no crash)', () => {
  const map = loadDecryptedPasswords('/nonexistent.ini', null, (b) => b.toString('utf8'));
  assert.equal(map.size, 0);
});
