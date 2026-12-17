'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const ssh = require('../src/lib/ssh');
const { fakeConn } = require('./helpers');

const SITE = {
  name: 's',
  sshHost: 'h',
  sshUser: 'u',
  wpPath: '/home/u/domains/example.test/public_html'
};

test('shellQuote: single-quotes and escapes embedded quotes', () => {
  assert.equal(ssh.shellQuote('plain'), "'plain'");
  assert.equal(ssh.shellQuote("it's"), `'it'\\''s'`);
  assert.equal(ssh.shellQuote('$(rm -rf /)'), "'$(rm -rf /)'");
});

test('wpCommand: quotes the path and skips plugins and themes', () => {
  assert.equal(
    ssh.wpCommand(SITE, 'core version'),
    "wp core version --path='/home/u/domains/example.test/public_html' --skip-plugins --skip-themes"
  );
});

test('siteUrl: explicit value wins, otherwise derived from the domain folder', () => {
  assert.equal(
    ssh.siteUrl({ ...SITE, siteUrl: 'https://custom.test' }),
    'https://custom.test'
  );
  assert.equal(ssh.siteUrl(SITE), 'https://example.test');
  assert.equal(ssh.siteUrl({ wpPath: '/var/www/html' }), null);
  assert.equal(ssh.siteUrl({}), null);
});

test('parseWpJson: extracts the JSON array around PHP notices', () => {
  assert.deepEqual(ssh.parseWpJson('Notice: x\n[{"a":1}]\nWarning: y', 'ctx'), [
    { a: 1 }
  ]);
  assert.throws(() => ssh.parseWpJson('nothing here', 'plugin list'), {
    message: /Could not parse WP-CLI JSON output \(plugin list\)/
  });
});

test('loadSites: validates the file', t => {
  t.mock.method(fs, 'existsSync', () => false);
  assert.throws(() => ssh.loadSites(), /Missing sites\.json/);

  t.mock.method(fs, 'existsSync', () => true);
  t.mock.method(fs, 'readFileSync', () => '{"sites":[]}');
  assert.throws(() => ssh.loadSites(), /non-empty "sites" array/);

  t.mock.method(fs, 'readFileSync', () =>
    JSON.stringify({ sites: [{ name: 'a', sshHost: 'h', sshUser: 'u' }] })
  );
  assert.throws(() => ssh.loadSites(), /missing "wpPath"/);

  const ok = [{ name: 'a', sshHost: 'h', sshUser: 'u', wpPath: '/w' }];
  t.mock.method(fs, 'readFileSync', () => JSON.stringify({ sites: ok }));
  assert.deepEqual(ssh.loadSites(), ok);
});

test('credentialsForSite: key, password or an error', t => {
  assert.deepEqual(ssh.credentialsForSite({ ...SITE, sshPassword: 'pw' }), {
    password: 'pw'
  });

  t.mock.method(fs, 'existsSync', () => true);
  t.mock.method(fs, 'readFileSync', () => 'PRIVATE KEY');
  assert.deepEqual(
    ssh.credentialsForSite({
      ...SITE,
      sshKeyPath: '/k',
      sshKeyPassphrase: 'p'
    }),
    { privateKey: 'PRIVATE KEY', passphrase: 'p' }
  );

  t.mock.method(fs, 'existsSync', () => false);
  assert.throws(
    () => ssh.credentialsForSite({ ...SITE, sshKeyPath: '/missing' }),
    /SSH key for site "s" not found/
  );
  assert.throws(
    () => ssh.credentialsForSite(SITE),
    /No credentials for site "s"/
  );
});

test('execCommand: collects stdout, stderr and the exit code', async () => {
  const conn = fakeConn(() => ({ code: 3, stdout: 'out', stderr: 'err' }));
  assert.deepEqual(await ssh.execCommand(conn, 'ls'), {
    code: 3,
    stdout: 'out',
    stderr: 'err'
  });
  assert.deepEqual(conn.commands, ['ls']);
});

test('execCommand: a null exit code counts as 0', async () => {
  const conn = {
    exec(_cmd, cb) {
      const { EventEmitter } = require('node:events');
      const s = new EventEmitter();
      s.stderr = new EventEmitter();
      cb(null, s);
      setImmediate(() => s.emit('close', null));
    }
  };
  assert.equal((await ssh.execCommand(conn, 'x')).code, 0);
});

test('execCommand: rejects on an exec error', async () => {
  const conn = {
    exec: (_cmd, cb) => cb(new Error('channel open failure'))
  };
  await assert.rejects(ssh.execCommand(conn, 'x'), /channel open failure/);
});

test('execCommand: rejects on timeout and closes the stream', async () => {
  let closed = false;
  const conn = {
    exec(_cmd, cb) {
      const { EventEmitter } = require('node:events');
      const s = new EventEmitter();
      s.stderr = new EventEmitter();
      s.close = () => {
        closed = true;
      };
      cb(null, s); // never emits 'close'
    }
  };
  await assert.rejects(
    ssh.execCommand(conn, 'sleep 99', { timeoutMs: 20 }),
    /Command timed out after 0\.02s: sleep 99/
  );
  assert.equal(closed, true);
});
