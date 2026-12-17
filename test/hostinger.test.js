'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const hostinger = require('../src/lib/hostinger');

const withConfig = (t, config) =>
  t.mock.method(fs, 'readFileSync', () => JSON.stringify(config));

const reply = (status, json) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => json
});

test('isConfigured: needs hostinger.apiToken in config.json', t => {
  withConfig(t, {});
  assert.equal(hostinger.isConfigured(), false);
  withConfig(t, { hostinger: { apiToken: 'tok' } });
  assert.equal(hostinger.isConfigured(), true);
});

test('calls without a token fail with setup instructions', async t => {
  withConfig(t, {});
  const fetchMock = t.mock.method(globalThis, 'fetch', async () =>
    reply(200, {})
  );
  await assert.rejects(
    hostinger.getPhpDetails('u', 'example.test'),
    /no hostinger\.apiToken/
  );
  assert.equal(fetchMock.mock.callCount(), 0);
});

test('getPhpDetails: GET with the bearer token', async t => {
  withConfig(t, { hostinger: { apiToken: 'tok' } });
  const fetchMock = t.mock.method(globalThis, 'fetch', async () =>
    reply(200, { php_version: '8.3' })
  );
  assert.deepEqual(await hostinger.getPhpDetails('u1', 'example.test'), {
    php_version: '8.3'
  });
  const [url, init] = fetchMock.mock.calls[0].arguments;
  assert.equal(
    String(url),
    'https://developers.hostinger.com/api/hosting/v1/accounts/u1/websites/example.test/php/details'
  );
  assert.equal(init.method, 'GET');
  assert.equal(init.headers.authorization, 'Bearer tok');
  assert.equal(init.body, undefined);
});

test('updatePhpVersion: PATCH with a JSON body', async t => {
  withConfig(t, { hostinger: { apiToken: 'tok' } });
  const fetchMock = t.mock.method(globalThis, 'fetch', async () =>
    reply(200, {})
  );
  await hostinger.updatePhpVersion('u1', 'example.test', '8.4');
  const [url, init] = fetchMock.mock.calls[0].arguments;
  assert.match(String(url), /\/php\/version$/);
  assert.equal(init.method, 'PATCH');
  assert.equal(init.headers['content-type'], 'application/json');
  assert.deepEqual(JSON.parse(init.body), { version: '8.4' });
});

test('clearCache: DELETE', async t => {
  withConfig(t, { hostinger: { apiToken: 'tok' } });
  const fetchMock = t.mock.method(globalThis, 'fetch', async () =>
    reply(200, {})
  );
  await hostinger.clearCache('u1', 'example.test');
  const [url, init] = fetchMock.mock.calls[0].arguments;
  assert.match(String(url), /\/cache\/clear$/);
  assert.equal(init.method, 'DELETE');
});

test('an error response becomes an Error with status and message', async t => {
  withConfig(t, { hostinger: { apiToken: 'tok' } });
  t.mock.method(globalThis, 'fetch', async () =>
    reply(403, { message: 'Forbidden' })
  );
  await assert.rejects(
    hostinger.clearCache('u', 'd'),
    /Hostinger DELETE .*: 403 Forbidden/
  );
  t.mock.method(globalThis, 'fetch', async () => ({
    ok: false,
    status: 500,
    json: async () => {
      throw new Error('not json');
    }
  }));
  await assert.rejects(hostinger.clearCache('u', 'd'), /: 500$/);
});

test('listDomains: accepts a bare array or { data }', async t => {
  withConfig(t, { hostinger: { apiToken: 'tok' } });
  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, [{ domain: 'a.test' }])
  );
  assert.deepEqual(await hostinger.listDomains(), [{ domain: 'a.test' }]);
  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, { data: [{ domain: 'b.test' }] })
  );
  assert.deepEqual(await hostinger.listDomains(), [{ domain: 'b.test' }]);
  t.mock.method(globalThis, 'fetch', async () => reply(200, {}));
  assert.deepEqual(await hostinger.listDomains(), []);
});

test('highestVersion: numeric order, not lexical', () => {
  assert.equal(
    hostinger.highestVersion({ 7.3: 'a', 8.4: 'b', 8.1: 'c', 8.5: 'd' }),
    '8.5'
  );
  assert.equal(hostinger.highestVersion({ '8.10': 'x', 8.9: 'y' }), '8.10');
  assert.equal(hostinger.highestVersion({}), null);
  assert.equal(hostinger.highestVersion(undefined), null);
});
