'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const gmail = require('../src/lib/gmail');

// The access token is cached at module level, so the order of these tests
// matters: the failing token refreshes run before the first successful one.

const AUTH = { clientId: 'id', clientSecret: 'secret', refreshToken: 'rt' };
const withAuth = (t, auth) =>
  t.mock.method(fs, 'readFileSync', () => JSON.stringify({ gmail: { auth } }));

const reply = (status, json) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => json
});

// Routes token refreshes and API calls to the given handlers.
function mockFetch(t, api) {
  return t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (String(url) === gmail.TOKEN_URL) {
      return reply(200, { access_token: 'access-1', expires_in: 3600 });
    }
    return api(new URL(url), init);
  });
}

test('exports the OAuth scope that allows trashing threads', () => {
  assert.match(gmail.SCOPE, /gmail\.modify$/);
});

test('without gmail.auth the user is told to run gmail:auth', async t => {
  t.mock.method(fs, 'readFileSync', () => '{}');
  await assert.rejects(gmail.findLabelId('x'), /no gmail\.auth/);
});

test('without a refresh token the user is told to run gmail:auth', async t => {
  withAuth(t, { clientId: 'id' });
  await assert.rejects(gmail.findLabelId('x'), /no refreshToken/);
});

test('a revoked refresh token explains how to recover', async t => {
  withAuth(t, AUTH);
  t.mock.method(globalThis, 'fetch', async () =>
    reply(400, { error: 'invalid_grant', error_description: 'Bad Request' })
  );
  await assert.rejects(
    gmail.findLabelId('x'),
    /token refresh failed: Bad Request \(refresh token expired or revoked/
  );
});

test('another token error is reported without the hint', async t => {
  withAuth(t, AUTH);
  t.mock.method(globalThis, 'fetch', async () =>
    reply(401, { error: 'invalid_client' })
  );
  await assert.rejects(
    gmail.findLabelId('x'),
    /refresh failed: invalid_client$/
  );
});

test('findLabelId: case-insensitive, null when missing; token is cached', async t => {
  withAuth(t, AUTH);
  const fetchMock = mockFetch(t, async () =>
    reply(200, { labels: [{ id: 'L1', name: 'DMARC' }] })
  );
  assert.equal(await gmail.findLabelId('dmarc'), 'L1');
  assert.equal(await gmail.findLabelId('nope'), null);
  const tokenCalls = fetchMock.mock.calls.filter(
    c => String(c.arguments[0]) === gmail.TOKEN_URL
  );
  assert.equal(tokenCalls.length, 1);
  const apiCall = fetchMock.mock.calls.find(
    c => String(c.arguments[0]) !== gmail.TOKEN_URL
  );
  assert.equal(apiCall.arguments[1].headers.authorization, 'Bearer access-1');
});

test('listThreadIds: follows nextPageToken', async t => {
  withAuth(t, AUTH);
  const pages = [
    { threads: [{ id: 'a' }, { id: 'b' }], nextPageToken: 'p2' },
    { threads: [{ id: 'c' }] }
  ];
  const seen = [];
  mockFetch(t, async url => {
    seen.push(url.searchParams.get('pageToken'));
    assert.equal(url.searchParams.get('labelIds'), 'L1');
    return reply(200, pages.shift());
  });
  assert.deepEqual(await gmail.listThreadIds('L1'), ['a', 'b', 'c']);
  assert.deepEqual(seen, [null, 'p2']);
});

test('listThreadIds: an empty label has no threads', async t => {
  withAuth(t, AUTH);
  mockFetch(t, async () => reply(200, {}));
  assert.deepEqual(await gmail.listThreadIds('L1'), []);
});

test('getThreadMessageIds and getRawMessage', async t => {
  withAuth(t, AUTH);
  mockFetch(t, async url => {
    if (url.pathname.endsWith('/threads/T1')) {
      assert.equal(url.searchParams.get('format'), 'minimal');
      return reply(200, { messages: [{ id: 'm1' }, { id: 'm2' }] });
    }
    assert.equal(url.searchParams.get('format'), 'raw');
    return reply(200, { raw: 'UkFX' });
  });
  assert.deepEqual(await gmail.getThreadMessageIds('T1'), ['m1', 'm2']);
  assert.equal(await gmail.getRawMessage('m1'), 'UkFX');
});

test('trashThread: POST to the trash endpoint', async t => {
  withAuth(t, AUTH);
  const fetchMock = mockFetch(t, async () => reply(200, {}));
  await gmail.trashThread('T9');
  const call = fetchMock.mock.calls.find(
    c => String(c.arguments[0]) !== gmail.TOKEN_URL
  );
  assert.match(String(call.arguments[0]), /\/threads\/T9\/trash$/);
  assert.equal(call.arguments[1].method, 'POST');
});

test('an API error carries status and Gmail message', async t => {
  withAuth(t, AUTH);
  mockFetch(t, async () => reply(404, { error: { message: 'Not Found' } }));
  await assert.rejects(gmail.trashThread('T9'), /POST .*: 404 Not Found/);
});
