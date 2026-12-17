'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const hostinger = require('../src/lib/hostinger');
const php = require('../src/php-check');

const site = { name: 'shop', username: 'u1', domain: 'shop.test' };
const updateReport = (over = {}) => ({
  results: [
    {
      site: 'shop',
      phpCompatibility: {
        incompatibleItems: [{ kind: 'plugin', name: 'old', requiresPhp: '8.5' }]
      },
      plugins: { updated: [] },
      themes: { updated: [] },
      translations: { updated: [] },
      ...over
    }
  ]
});

const details = (current, supported) => ({
  php_version: current,
  php_versions: {
    supported: Object.fromEntries(supported.map(v => [v, `PHP ${v}`]))
  }
});

test('incompatibilityReason: names the plugins that block the bump', () => {
  assert.equal(
    php.incompatibilityReason(updateReport(), 'shop'),
    'plugin "old" requires PHP 8.5'
  );
  assert.equal(
    php.incompatibilityReason(updateReport({ phpCompatibility: null }), 'shop'),
    null
  );
  assert.equal(php.incompatibilityReason(updateReport(), 'other'), null);
  assert.equal(php.incompatibilityReason(null, 'shop'), null);
});

test('hasAppliedChanges: any updated plugin, theme or translation', () => {
  assert.equal(php.hasAppliedChanges(updateReport(), 'shop'), false);
  for (const key of ['plugins', 'themes', 'translations']) {
    assert.equal(
      php.hasAppliedChanges(updateReport({ [key]: { updated: [1] } }), 'shop'),
      true,
      key
    );
  }
  assert.equal(php.hasAppliedChanges(updateReport(), 'other'), false);
  assert.equal(php.hasAppliedChanges(null, 'shop'), false);
});

test('checkSite: every outcome', async t => {
  const get = t.mock.method(hostinger, 'getPhpDetails', async () =>
    details('8.3', ['8.3', '8.4'])
  );
  const put = t.mock.method(hostinger, 'updatePhpVersion', async () => ({}));
  const clean = updateReport({ phpCompatibility: null });

  assert.deepEqual(await php.checkSite({ name: 'x' }, clean, false), {
    site: 'x',
    outcome: 'failed',
    error: 'Missing sshUser or wpPath-derived domain in sites.json'
  });

  assert.deepEqual(await php.checkSite(site, clean, false), {
    site: 'shop',
    current: '8.3',
    highest: '8.4',
    newVersion: '8.4',
    outcome: 'bumped'
  });
  assert.deepEqual(put.mock.calls[0].arguments, ['u1', 'shop.test', '8.4']);

  assert.equal(
    (await php.checkSite(site, clean, true)).outcome,
    'available-dry-run'
  );
  assert.equal(put.mock.callCount(), 1);

  const blocked = await php.checkSite(site, updateReport(), false);
  assert.equal(blocked.outcome, 'skipped-compat');
  assert.match(blocked.reason, /requires PHP 8\.5/);

  get.mock.mockImplementation(async () => details('8.4', ['8.3', '8.4']));
  assert.equal((await php.checkSite(site, clean, false)).outcome, 'up-to-date');
  get.mock.mockImplementation(async () => details('8.4', []));
  assert.deepEqual(await php.checkSite(site, clean, false), {
    site: 'shop',
    current: '8.4',
    highest: '8.4',
    outcome: 'up-to-date'
  });

  get.mock.mockImplementation(async () => {
    throw new Error('HTTP 500');
  });
  assert.deepEqual(await php.checkSite(site, clean, false), {
    site: 'shop',
    outcome: 'failed',
    error: 'HTTP 500'
  });

  get.mock.mockImplementation(async () => details('8.3', ['8.4']));
  put.mock.mockImplementation(async () => {
    throw new Error('denied');
  });
  assert.equal((await php.checkSite(site, clean, false)).error, 'denied');
});

test('clearCacheIfChanged: only on real runs that changed something', async t => {
  const clear = t.mock.method(hostinger, 'clearCache', async () => ({}));
  const changed = updateReport({ plugins: { updated: [1] } });
  assert.equal(await php.clearCacheIfChanged(site, changed, false), 'cleared');
  assert.equal(
    await php.clearCacheIfChanged(site, changed, true),
    'skipped-no-changes'
  );
  assert.equal(
    await php.clearCacheIfChanged(site, updateReport(), false),
    'skipped-no-changes'
  );
  assert.equal(
    await php.clearCacheIfChanged({ name: 'shop' }, changed, false),
    'skipped-no-changes'
  );
  clear.mock.mockImplementation(async () => {
    throw new Error('x');
  });
  assert.equal(await php.clearCacheIfChanged(site, changed, false), 'failed');
});

function captureMain(t, { configured, sites = [], report = null, argv = [] }) {
  const written = [];
  t.mock.method(fs, 'mkdirSync', () => {});
  t.mock.method(fs, 'writeFileSync', (file, content) =>
    written.push({ file: String(file), content })
  );
  t.mock.method(fs, 'existsSync', () => report !== null);
  t.mock.method(fs, 'readdirSync', () => ['2026-12-01-000000-wp-update.json']);
  t.mock.method(fs, 'statSync', () => ({ mtimeMs: 1 }));
  t.mock.method(fs, 'readFileSync', p =>
    String(p).endsWith('sites.json')
      ? JSON.stringify({ sites })
      : JSON.stringify(report)
  );
  t.mock.method(hostinger, 'isConfigured', () => configured);
  const logs = [];
  t.mock.method(console, 'log', (...a) => logs.push(a.join(' ')));
  t.mock.property(process, 'argv', ['node', 'php-check.js', ...argv]);
  return { written, logs };
}

test('loadSites: name, user and domain folder from sites.json', t => {
  captureMain(t, {
    configured: true,
    sites: [
      { name: 'a', sshUser: 'u', wpPath: '/h/domains/a.test/public_html' },
      { name: 'b' }
    ]
  });
  assert.deepEqual(php.loadSites(), [
    { name: 'a', username: 'u', domain: 'a.test' },
    { name: 'b', username: undefined, domain: null }
  ]);
});

test('main: without a Hostinger token the step is reported unavailable', async t => {
  const { written, logs } = captureMain(t, { configured: false });
  await php.main();
  assert.deepEqual(JSON.parse(written[0].content), { unavailable: true });
  assert.match(logs[0], /not configured/);
});

test('main: bumps PHP, clears caches and summarizes', async t => {
  const { written, logs } = captureMain(t, {
    configured: true,
    sites: [
      {
        name: 'shop',
        sshUser: 'u1',
        wpPath: '/h/domains/shop.test/public_html'
      }
    ],
    report: updateReport({ phpCompatibility: null, plugins: { updated: [1] } })
  });
  t.mock.method(hostinger, 'getPhpDetails', async () =>
    details('8.3', ['8.3', '8.4'])
  );
  t.mock.method(hostinger, 'updatePhpVersion', async () => ({}));
  t.mock.method(hostinger, 'clearCache', async () => ({}));
  await php.main();
  const out = JSON.parse(written[0].content);
  assert.equal(out.sites[0].outcome, 'bumped');
  assert.equal(out.sites[0].cacheClear, 'cleared');
  assert.match(
    logs[0],
    /1 site\(s\), 1 bumped, 0 needing attention, 1 cache\(s\) cleared\./
  );
});

test('main: --dry-run is honored and a failing site sets the exit code', async t => {
  const { logs } = captureMain(t, {
    configured: true,
    sites: [
      {
        name: 'shop',
        sshUser: 'u1',
        wpPath: '/h/domains/shop.test/public_html'
      }
    ],
    report: updateReport(),
    argv: ['--dry-run']
  });
  t.mock.method(hostinger, 'getPhpDetails', async () => {
    throw new Error('HTTP 500');
  });
  {
    const saved = process.exitCode;
    process.exitCode = 0;
    t.after(() => {
      process.exitCode = saved;
    });
  }
  await php.main();
  assert.match(logs[0], /\(dry run\)\.$/);
  assert.equal(process.exitCode, 1);
});
