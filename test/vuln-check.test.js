'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vuln = require('../src/vuln-check');

const wpUpdate = {
  results: [
    {
      site: 'shop',
      plugins: {
        installed: [
          { name: 'acme', version: '1.0.0' },
          { name: '_private', version: '1' }
        ]
      },
      themes: { installed: [{ name: 'twenty', version: '2.0' }] }
    },
    {
      site: 'blog',
      plugins: { installed: [{ name: 'acme', version: '2.5.0' }] }
    },
    { site: 'empty' }
  ]
};

const reply = (status, json) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => json
});

test('collectInstalled: unique slugs with the sites that have them', () => {
  const out = vuln.collectInstalled(wpUpdate);
  assert.deepEqual(out.plugin.get('acme'), [
    { site: 'shop', version: '1.0.0' },
    { site: 'blog', version: '2.5.0' }
  ]);
  assert.deepEqual([...out.theme.keys()], ['twenty']);
  assert.deepEqual(vuln.collectInstalled(null).plugin.size, 0);
});

test('versionAffected: inclusive/exclusive bounds, missing bounds are open', () => {
  const range = {
    min_version: '1.0',
    min_operator: 'ge',
    max_version: '2.0',
    max_operator: 'lt'
  };
  assert.equal(vuln.versionAffected('1.5', range), true);
  assert.equal(vuln.versionAffected('1.0', range), true);
  assert.equal(vuln.versionAffected('2.0', range), false);
  assert.equal(vuln.versionAffected('0.9', range), false);
  assert.equal(vuln.versionAffected('9.9', { max_version: null }), true);
  assert.equal(
    vuln.versionAffected('1.0', { max_version: '1.0', max_operator: 'le' }),
    true
  );
  assert.equal(vuln.versionAffected('1.0', undefined), true);
});

test('fetchVulnerabilities: API shapes and errors', async t => {
  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, { error: 0, data: { vulnerability: [{ name: 'XSS' }] } })
  );
  assert.deepEqual(await vuln.fetchVulnerabilities('plugin', 'acme'), [
    { name: 'XSS' }
  ]);

  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, { error: 0, data: {} })
  );
  assert.deepEqual(await vuln.fetchVulnerabilities('plugin', 'acme'), []);

  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, { error: 1, message: 'bad' })
  );
  await assert.rejects(
    vuln.fetchVulnerabilities('plugin', 'a'),
    /plugin\/a: bad/
  );
  t.mock.method(globalThis, 'fetch', async () => reply(200, { error: 1 }));
  await assert.rejects(vuln.fetchVulnerabilities('plugin', 'a'), /API error/);

  t.mock.method(globalThis, 'fetch', async () => reply(500, {}));
  await assert.rejects(vuln.fetchVulnerabilities('plugin', 'a'), /HTTP 500/);

  const calls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    calls.push(String(url));
    return reply(404, {});
  });
  await assert.rejects(
    vuln.fetchVulnerabilities('theme', 'a b'),
    /not a WordPress\.org slug/
  );
  assert.equal(calls[0], 'https://www.wpvulnerability.net/theme/a%20b/');
});

test('checkSlug: flags only the installs inside the vulnerable range', async t => {
  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, {
      data: {
        vulnerability: [
          {
            name: 'SQL injection',
            operator: { max_version: '2.0', max_operator: 'lt', unfixed: '0' },
            source: [{ id: 'CVE-1' }, { id: 'CVE-2' }]
          },
          {
            name: 'Unpatched',
            operator: { min_version: '2.5', min_operator: 'ge', unfixed: 1 }
          }
        ]
      }
    })
  );
  const installs = [
    { site: 'shop', version: '1.0.0' },
    { site: 'blog', version: '2.5.0' }
  ];
  const res = await vuln.checkSlug('plugin', 'acme', installs);
  assert.equal(res.error, null);
  assert.deepEqual(res.flagged, [
    {
      site: 'shop',
      kind: 'plugin',
      slug: 'acme',
      installedVersion: '1.0.0',
      name: 'SQL injection',
      unfixed: false,
      fixedIn: '2.0',
      sources: ['CVE-1', 'CVE-2']
    },
    {
      site: 'blog',
      kind: 'plugin',
      slug: 'acme',
      installedVersion: '2.5.0',
      name: 'Unpatched',
      unfixed: true,
      fixedIn: null,
      sources: []
    }
  ]);
});

test('checkSlug: no vulnerabilities, skipped slugs and lookup errors', async t => {
  const installs = [{ site: 'shop', version: '1' }];
  t.mock.method(globalThis, 'fetch', async () =>
    reply(200, { data: { vulnerability: [] } })
  );
  assert.deepEqual(await vuln.checkSlug('plugin', 'a', installs), {
    kind: 'plugin',
    slug: 'a',
    error: null,
    flagged: []
  });

  t.mock.method(globalThis, 'fetch', async () => reply(404, {}));
  assert.deepEqual(await vuln.checkSlug('plugin', '_x', installs), {
    kind: 'plugin',
    slug: '_x',
    error: null,
    skipped: true,
    sites: ['shop'],
    flagged: []
  });

  t.mock.method(globalThis, 'fetch', async () => reply(503, {}));
  const failed = await vuln.checkSlug('plugin', 'a', installs);
  assert.match(failed.error, /HTTP 503/);
});

// main() writes reports/<ts>-vuln.json; capture it instead of touching disk.
function captureMain(t, { reports, files = {} }) {
  const written = [];
  t.mock.method(fs, 'mkdirSync', () => {});
  t.mock.method(fs, 'writeFileSync', (file, content) =>
    written.push({ file: String(file), content })
  );
  t.mock.method(fs, 'existsSync', () => reports !== null);
  t.mock.method(fs, 'readdirSync', () => reports || []);
  t.mock.method(fs, 'statSync', p => ({
    mtimeMs: String(p).includes('12-02') ? 2 : 1
  }));
  t.mock.method(fs, 'readFileSync', p => {
    const name = Object.keys(files).find(k => String(p).includes(k));
    if (!name) throw new Error('ENOENT');
    return files[name];
  });
  const logs = [];
  t.mock.method(console, 'log', (...a) => logs.push(a.join(' ')));
  return { written, logs };
}

test('main: no wp-update report means the check is skipped', async t => {
  const { written, logs } = captureMain(t, { reports: null });
  await vuln.main();
  assert.match(written[0].file, /-vuln\.json$/);
  assert.deepEqual(JSON.parse(written[0].content), {
    unavailable: true,
    reason: 'no wp-update.json found'
  });
  assert.match(logs[0], /skipped/);
});

test('main: checks every unique slug and writes the report', async t => {
  const { written, logs } = captureMain(t, {
    reports: [
      '2026-12-01-000000-wp-update.json',
      '2026-12-02-000000-wp-update.json'
    ],
    files: { '12-02': JSON.stringify(wpUpdate) }
  });
  t.mock.method(globalThis, 'fetch', async url => {
    if (String(url).includes('/_private/')) return reply(404, {});
    if (String(url).includes('/theme/twenty/')) return reply(500, {});
    return reply(200, {
      data: {
        vulnerability: [
          {
            name: 'Old bug',
            operator: { max_version: '2.0', max_operator: 'lt' }
          }
        ]
      }
    });
  });
  {
    const saved = process.exitCode;
    process.exitCode = 0;
    t.after(() => {
      process.exitCode = saved;
    });
  }
  await vuln.main();
  const report = JSON.parse(written[0].content);
  assert.equal(report.checked, 3);
  assert.deepEqual(
    report.flagged.map(f => `${f.site}:${f.slug}`),
    ['shop:acme']
  );
  assert.deepEqual(report.skipped, [
    { kind: 'plugin', slug: '_private', sites: ['shop'] }
  ]);
  assert.equal(report.errors.length, 1);
  assert.match(report.errors[0], /^theme\/twenty: .*HTTP 500$/);
  assert.ok(
    logs.some(l =>
      /3 slug\(s\) checked, 1 vulnerable install\(s\) found, 1 not on WordPress\.org, 1 lookup error/.test(
        l
      )
    )
  );
  assert.ok(logs.some(l => /not checked: plugin _private \(shop\)/.test(l)));
});

test('loadLatestWpUpdate: an unreadable newest report gives null', t => {
  captureMain(t, { reports: ['2026-12-02-000000-wp-update.json'], files: {} });
  assert.equal(vuln.loadLatestWpUpdate(), null);
});
