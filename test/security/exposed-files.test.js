'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const exposed = require('../../src/lib/security/exposed-files');
const { makeCtx, has } = require('../helpers');

const notFound = () =>
  new Response('<html>Not found</html>', {
    status: 404,
    headers: { 'content-type': 'text/html' }
  });
const file = (body, type = 'text/plain', status = 200) =>
  new Response(body, { status, headers: { 'content-type': type } });

// `routes` maps a path (with query) to a Response factory; the rest is 404.
function mockSite(t, routes) {
  return t.mock.method(globalThis, 'fetch', async url => {
    const u = new URL(String(url));
    const make = routes[u.pathname + u.search];
    if (make instanceof Error) throw make;
    return make ? make() : notFound();
  });
}

test('nothing exposed: no findings', async t => {
  mockSite(t, {});
  const res = await exposed.run(makeCtx());
  assert.deepEqual(res.findings, []);
  assert.equal(res.snapshot, null);
});

test('soft-404 pages that answer 200 with HTML are not findings', async t => {
  t.mock.method(globalThis, 'fetch', async () =>
    file('<html>Welcome</html>', 'text/html; charset=utf-8')
  );
  const res = await exposed.run(makeCtx());
  assert.equal(
    res.findings.some(f => f.message.startsWith('publicly readable')),
    false
  );
});

test('exposed secrets are alerts, logs are warnings', async t => {
  mockSite(t, {
    '/.git/HEAD': () => file('ref: refs/heads/main\n'),
    '/.env': () => file('DB_PASSWORD=secret\n'),
    '/wp-config.php.bak': () => file("<?php define('DB_NAME', 'x');"),
    '/backup.sql': () => file('-- MySQL dump 10.13\nCREATE TABLE x'),
    '/backup.zip': () => file('PK\u0003\u0004rest', 'application/zip'),
    '/backup.tar.gz': () =>
      new Response(new Uint8Array([0x1f, 0x8b, 8, 0]), {
        status: 200,
        headers: { 'content-type': 'application/gzip' }
      }),
    '/demo.test.zip': () => file('PK\u0003\u0004', 'application/zip', 206),
    '/wp-content/debug.log': () =>
      file('[01-Dec-2026 10:00:00 UTC] PHP Warning: x in /a.php'),
    '/error_log': () => file('PHP Fatal error: boom')
  });
  const res = await exposed.run(makeCtx());
  const alert = res.findings.find(f => f.severity === 'alert').message;
  for (const p of [
    '/.git/HEAD',
    '/.env',
    '/wp-config.php.bak',
    '/backup.sql',
    '/backup.zip',
    '/backup.tar.gz',
    '/demo.test.zip'
  ]) {
    assert.ok(alert.includes(p), `${p} in ${alert}`);
  }
  assert.ok(
    has(res, 'warn', 'publicly readable: /wp-content/debug.log, /error_log')
  );
});

test('xmlrpc.php: warns, or informs when expected', async t => {
  mockSite(t, { '/xmlrpc.php': () => file('', 'text/plain', 405) });
  let res = await exposed.run(makeCtx());
  assert.ok(has(res, 'warn', 'xmlrpc.php is open (set expectXmlrpc'));

  mockSite(t, {
    '/xmlrpc.php': () => file('XML-RPC server accepts POST requests only.')
  });
  res = await exposed.run(
    makeCtx({ config: { ...makeCtx().config, expectXmlrpc: true } })
  );
  assert.ok(has(res, 'info', 'xmlrpc.php is open (expected)'));
});

test('user enumeration through the REST API and ?author=1', async t => {
  mockSite(t, {
    '/wp-json/wp/v2/users': () =>
      file('[{"id":1,"slug":"admin"}]', 'application/json'),
    '/?author=1': () =>
      new Response(null, {
        status: 301,
        headers: { location: 'https://demo.test/author/admin/' }
      })
  });
  let res = await exposed.run(makeCtx());
  assert.ok(
    has(
      res,
      'warn',
      'user enumeration possible via /wp-json/wp/v2/users, /?author=1 (set expectUserEnumeration'
    )
  );

  res = await exposed.run(
    makeCtx({ config: { ...makeCtx().config, expectUserEnumeration: true } })
  );
  assert.ok(has(res, 'info', '(expected)'));
});

test('network errors on a probe mean nothing is exposed', async t => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('ECONNRESET');
  });
  const res = await exposed.run(makeCtx());
  assert.deepEqual(res.findings, []);
});

test('a site without a URL is an error', async () => {
  const site = { name: 'x', sshHost: 'h', sshUser: 'u', wpPath: '/var/www' };
  await assert.rejects(exposed.run(makeCtx({ site })), /no siteUrl/);
});
