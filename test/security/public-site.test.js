'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const publicSite = require('../../src/lib/security/public-site');
const { makeCtx, has } = require('../helpers');

const page = (body, status = 200) =>
  new Response(body, { status, headers: { 'content-type': 'text/html' } });
const redirect = (location, status = 302) =>
  new Response(null, { status, headers: { location } });

// `handler(url, userAgent)` returns a Response; one call per request.
function mockSite(t, handler) {
  return t.mock.method(globalThis, 'fetch', async (url, init) =>
    handler(String(url), init.headers['user-agent'])
  );
}

const HOME =
  '<html><body><script src="https://demo.test/a.js"></script>Hello</body></html>';

test('a healthy homepage: only the external domain inventory', async t => {
  mockSite(t, () =>
    page(
      '<script src="//cdn.example/x.js"></script><iframe src="https://www.youtube.com/e"></iframe><link href="https://fonts.example/css" rel="stylesheet">' +
        HOME
    )
  );
  const res = await publicSite.run(makeCtx());
  assert.deepEqual(res.snapshot.domains, [
    'cdn.example',
    'fonts.example',
    'www.youtube.com'
  ]);
  assert.deepEqual(
    res.findings.map(f => f.severity),
    ['info']
  );
});

test('a redirect to another domain is an alert for each visitor type', async t => {
  mockSite(t, () => redirect('https://spam.example/landing'));
  const res = await publicSite.run(makeCtx());
  assert.ok(
    has(
      res,
      'alert',
      'homepage redirects visitor to foreign domain spam.example'
    )
  );
  assert.ok(
    has(
      res,
      'alert',
      'homepage redirects Googlebot to foreign domain spam.example'
    )
  );
});

test('same-site redirects are followed', async t => {
  mockSite(t, url =>
    url === 'https://demo.test/'
      ? redirect('https://www.demo.test/home')
      : page(HOME)
  );
  const res = await publicSite.run(makeCtx());
  assert.equal(
    res.findings.some(f => f.severity === 'alert'),
    false
  );
});

test('too many redirects is an error', async t => {
  mockSite(t, url => redirect(`${url}x`));
  await assert.rejects(publicSite.run(makeCtx()), /too many redirects/);
});

test('HTTP errors: 5xx alerts, 4xx warns (Googlebot only informs)', async t => {
  mockSite(t, (_url, ua) =>
    ua.includes('Googlebot') ? page('blocked', 403) : page('down', 503)
  );
  let res = await publicSite.run(makeCtx());
  assert.ok(has(res, 'alert', 'HTTP 503 for visitor'));
  assert.ok(has(res, 'info', 'HTTP 403 for Googlebot'));

  mockSite(t, () => page('nope', 404));
  res = await publicSite.run(makeCtx());
  assert.ok(has(res, 'warn', 'HTTP 404 for visitor'));
  assert.ok(has(res, 'info', 'HTTP 404 for Googlebot'));
});

test('the WordPress critical-error page is an alert', async t => {
  mockSite(t, () => page('There has been a critical error on this website'));
  const res = await publicSite.run(makeCtx());
  assert.ok(has(res, 'alert', 'critical-error page'));
});

test('client-side redirects to another domain are an alert', async t => {
  mockSite(t, () =>
    page(
      '<meta http-equiv="refresh" content="0; url=https://evil.example/x"><script>location.href="https://other.example/y"</script>'
    )
  );
  const res = await publicSite.run(makeCtx());
  assert.ok(
    has(
      res,
      'alert',
      'client-side redirect to foreign domain for visitor: evil.example, other.example'
    )
  );
});

test('SEO-spam keywords only count in visible text', async t => {
  mockSite(t, () =>
    page('<script>var casino=1</script><p>Buy cheap VIAGRA now</p>')
  );
  const res = await publicSite.run(makeCtx());
  assert.ok(
    has(
      res,
      'warn',
      'SEO-spam keyword(s) on homepage for visitor: viagra, buy cheap'
    )
  );
  assert.equal(has(res, 'warn', 'casino'), false);
});

test('new external domains since the baseline are an alert', async t => {
  mockSite(t, () => page('<script src="https://new.example/a.js"></script>'));
  const res = await publicSite.run(
    makeCtx({ baseline: { domains: ['old.example'] } })
  );
  assert.ok(
    has(
      res,
      'alert',
      'new external domain(s) loaded by the homepage: new.example'
    )
  );
});

test('a site without a URL is an error', async () => {
  const site = { name: 'x', sshHost: 'h', sshUser: 'u', wpPath: '/var/www' };
  await assert.rejects(publicSite.run(makeCtx({ site })), /no siteUrl/);
});
