'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const nodeTls = require('node:tls');
const { EventEmitter } = require('node:events');
const tlsCheck = require('../../src/lib/security/tls');
const { makeCtx, has } = require('../helpers');

const DAY = 86400000;
const inDays = n => new Date(Date.now() + n * DAY + 3600000);

// Replaces tls.connect with a fake socket that presents one certificate.
function mockCert(
  t,
  { validTo, authorized = true, error = null, hang = false } = {}
) {
  return t.mock.method(nodeTls, 'connect', (_opts, onSecure) => {
    const socket = new EventEmitter();
    socket.getPeerCertificate = () =>
      validTo ? { valid_to: validTo.toUTCString() } : {};
    socket.authorized = authorized;
    socket.authorizationError = error;
    socket.end = () => {};
    socket.destroy = () => {};
    socket.setTimeout = (_ms, onTimeout) => {
      if (hang) setImmediate(onTimeout);
    };
    if (!hang) setImmediate(onSecure);
    return socket;
  });
}

test('a certificate with plenty of time left is informational', async t => {
  mockCert(t, { validTo: inDays(60) });
  const res = await tlsCheck.run(makeCtx());
  assert.deepEqual(
    res.findings.map(f => f.severity),
    ['info']
  );
  assert.ok(has(res, 'info', 'TLS certificate valid for 60 more day(s)'));
});

test('expiry thresholds: warn, alert, expired', async t => {
  mockCert(t, { validTo: inDays(10) });
  assert.ok(
    has(
      await tlsCheck.run(makeCtx()),
      'warn',
      'TLS certificate expires in 10 day(s)'
    )
  );
  mockCert(t, { validTo: inDays(3) });
  assert.ok(
    has(
      await tlsCheck.run(makeCtx()),
      'alert',
      'TLS certificate expires in 3 day(s)'
    )
  );
  mockCert(t, { validTo: inDays(-2) });
  assert.ok(
    has(
      await tlsCheck.run(makeCtx()),
      'alert',
      'TLS certificate expired 2 day(s) ago'
    )
  );
});

test('an untrusted certificate is an alert', async t => {
  mockCert(t, { validTo: inDays(60), authorized: false, error: 'self-signed' });
  const res = await tlsCheck.run(makeCtx());
  assert.ok(has(res, 'alert', 'not trusted: self-signed'));
});

test('no certificate, a socket error and a timeout', async t => {
  mockCert(t, {});
  assert.ok(
    has(
      await tlsCheck.run(makeCtx()),
      'alert',
      'could not read the TLS certificate'
    )
  );

  t.mock.method(nodeTls, 'connect', () => {
    const socket = new EventEmitter();
    socket.setTimeout = () => {};
    setImmediate(() => socket.emit('error', new Error('ECONNREFUSED')));
    return socket;
  });
  await assert.rejects(tlsCheck.run(makeCtx()), /ECONNREFUSED/);

  mockCert(t, { hang: true });
  await assert.rejects(tlsCheck.run(makeCtx()), /TLS connection timed out/);
});

test('domain registration expiry from the Hostinger account', async t => {
  mockCert(t, { validTo: inDays(60) });
  const shared = domain => ({ domains: new Map([[domain, inDays(20)]]) });
  let res = await tlsCheck.run(makeCtx({ shared: shared('demo.test') }));
  assert.ok(has(res, 'warn', 'domain registration expires in 20 day(s)'));

  res = await tlsCheck.run(
    makeCtx({ shared: { domains: new Map([['demo.test', inDays(200)]]) } })
  );
  assert.ok(has(res, 'info', 'domain registered for 200 more day(s)'));

  res = await tlsCheck.run(makeCtx({ shared: shared('other.test') }));
  assert.ok(has(res, 'info', 'domain is not in the Hostinger account'));

  res = await tlsCheck.run(makeCtx({ shared: { domainsError: 'HTTP 500' } }));
  assert.ok(has(res, 'info', 'domain expiry unavailable: HTTP 500'));
});

test('a site without a URL is an error', async () => {
  const site = { name: 'x', sshHost: 'h', sshUser: 'u', wpPath: '/var/www' };
  await assert.rejects(tlsCheck.run(makeCtx({ site })), /no siteUrl/);
});

test('prepare: loads the domain portfolio once, tolerating failures', async t => {
  t.mock.method(fs, 'readFileSync', () => '{}');
  let shared = {};
  await tlsCheck.prepare([], shared);
  assert.equal(shared.domains, null);

  t.mock.method(fs, 'readFileSync', () => '{"hostinger":{"apiToken":"t"}}');
  t.mock.method(globalThis, 'fetch', async () => ({
    ok: true,
    status: 200,
    json: async () => [
      { domain: 'WWW.Demo.test', expires_at: '2030-01-01T00:00:00Z' },
      { domain: 'old.test', expiration_date: '2029-05-05' },
      { domain: 'noexpiry.test' },
      { expires_at: '2030-01-01' }
    ]
  }));
  shared = {};
  await tlsCheck.prepare([], shared);
  assert.deepEqual([...shared.domains.keys()], ['demo.test', 'old.test']);

  t.mock.method(globalThis, 'fetch', async () => ({
    ok: false,
    status: 500,
    json: async () => ({ message: 'down' })
  }));
  shared = {};
  await tlsCheck.prepare([], shared);
  assert.equal(shared.domains, null);
  assert.match(shared.domainsError, /500 down/);
});
