'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const common = require('../../src/lib/security/common');
const { fakeConn, wpOut, makeCtx } = require('../helpers');

test('finding builds { severity, message }', () => {
  assert.deepEqual(common.finding('warn', 'x'), {
    severity: 'warn',
    message: 'x'
  });
});

test('bare: lowercases and drops www.', () => {
  assert.equal(common.bare('WWW.Example.COM'), 'example.com');
  assert.equal(common.bare(null), '');
});

test('siteDomain: the domain folder inside wpPath', () => {
  assert.equal(
    common.siteDomain({ wpPath: '/home/u/domains/shop.test/public_html' }),
    'shop.test'
  );
  assert.equal(common.siteDomain({ wpPath: '/var/www' }), null);
  assert.equal(common.siteDomain({}), null);
});

test('sameSite: the host itself or a subdomain, ignoring www', () => {
  assert.equal(common.sameSite('www.example.com', 'example.com'), true);
  assert.equal(common.sameSite('cdn.example.com', 'example.com'), true);
  assert.equal(common.sameSite('evilexample.com', 'example.com'), false);
  assert.equal(common.sameSite('example.com.evil.io', 'example.com'), false);
  assert.equal(common.sameSite('', 'example.com'), false);
  assert.equal(common.sameSite('example.com', null), false);
});

test('hostOf: hostname or null', () => {
  assert.equal(common.hostOf('https://a.example.com/x?y=1'), 'a.example.com');
  assert.equal(common.hostOf('not a url'), null);
});

test('list: truncates long lists', () => {
  assert.equal(common.list(['a', 'b']), 'a, b');
  assert.equal(common.list(['1', '2', '3', '4'], 2), '1, 2 (+2 more)');
});

test('setDiff: items missing from the baseline (null baseline = all new)', () => {
  assert.deepEqual(common.setDiff(['a', 'b', 'c'], ['b']), ['a', 'c']);
  assert.deepEqual(common.setDiff(['a'], null), ['a']);
});

test('sh: runs inside the site folder under a remote timeout', async () => {
  const conn = fakeConn(() => ({ stdout: 'ok' }));
  const ctx = makeCtx({ conn });
  const res = await common.sh(ctx, "echo 'hi'", 30);
  assert.equal(res.stdout, 'ok');
  assert.equal(
    conn.commands[0],
    `cd '${ctx.site.wpPath}' && timeout 30 sh -c 'echo '\\''hi'\\'''`
  );
});

test('wpEval: returns the JSON the PHP body produced', async () => {
  const conn = fakeConn(() => wpOut({ a: [1, 2] }));
  const ctx = makeCtx({ conn });
  assert.deepEqual(await common.wpEval(ctx, 'return 1;', { k: 'v' }), {
    a: [1, 2]
  });
  const cmd = conn.commands[0];
  assert.match(cmd, /^timeout 120 wp eval /);
  // Parameters travel as base64 JSON, never interpolated into the PHP.
  assert.ok(cmd.includes(Buffer.from('{"k":"v"}').toString('base64')));
});

test('wpEval: a failing command or missing marker is an error', async () => {
  const failing = makeCtx({
    conn: fakeConn(() => ({ code: 1, stderr: 'PHP Fatal error' }))
  });
  await assert.rejects(
    common.wpEval(failing, 'return 1;'),
    /wp eval failed \(exit 1\): PHP Fatal error/
  );
  const silent = makeCtx({ conn: fakeConn(() => ({ stdout: 'no marker' })) });
  await assert.rejects(common.wpEval(silent, 'return 1;'), /wp eval failed/);
});
