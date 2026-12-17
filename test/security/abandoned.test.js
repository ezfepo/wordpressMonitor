'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const abandoned = require('../../src/lib/security/abandoned');
const { makeCtx, has } = require('../helpers');

const YEAR = 365.25 * 86400000;
const yearsAgo = n => new Date(Date.now() - n * YEAR);

const item = (name, status = 'active') => ({ name, status });
const wpUpdate = (plugins, themes = []) => ({
  results: [
    {
      site: 'demo',
      plugins: { installed: plugins },
      themes: { installed: themes }
    }
  ]
});

const info = entries => new Map(Object.entries(entries));

test('no wp-update report for the site: unavailable', async () => {
  let res = await abandoned.run(makeCtx({ shared: {} }));
  assert.equal(res.unavailable, true);
  res = await abandoned.run(
    makeCtx({ shared: { wpUpdate: { results: [] }, info: info({}) } })
  );
  assert.ok(has(res, 'info', 'no wp-update.json entry for this site'));
});

test('closed, stale, inactive and unknown items are reported by severity', async () => {
  const shared = {
    wpUpdate: wpUpdate(
      [
        item('closed-plugin'),
        item('stale-plugin'),
        item('fresh-plugin'),
        item('idle-plugin', 'inactive'),
        item('mystery-plugin'),
        item('errored-plugin'),
        item('mu.php', 'must-use'),
        item('hostinger-auto-updates'),
        item('dropin', 'dropin')
      ],
      [item('idle-theme', 'inactive'), item('old-theme')]
    ),
    info: info({
      'plugin/closed-plugin': { state: 'closed', lastUpdated: null },
      'plugin/stale-plugin': { state: 'ok', lastUpdated: yearsAgo(3) },
      'plugin/fresh-plugin': { state: 'ok', lastUpdated: yearsAgo(0.5) },
      'plugin/idle-plugin': { state: 'ok', lastUpdated: yearsAgo(1) },
      'plugin/mystery-plugin': { state: 'unknown', lastUpdated: null },
      'plugin/errored-plugin': { state: 'error', error: 'HTTP 500' },
      'theme/idle-theme': { state: 'ok', lastUpdated: null },
      'theme/old-theme': { state: 'ok', lastUpdated: yearsAgo(5) }
    })
  };
  const res = await abandoned.run(makeCtx({ shared }));
  assert.ok(has(res, 'alert', 'closed on wordpress.org: plugin closed-plugin'));
  assert.ok(
    has(res, 'warn', 'not updated in over 2 years: plugin stale-plugin (')
  );
  assert.ok(has(res, 'warn', 'theme old-theme ('));
  assert.ok(
    has(res, 'warn', 'inactive plugins (remove if unused): idle-plugin')
  );
  assert.ok(has(res, 'info', 'inactive themes: idle-theme'));
  assert.ok(
    has(res, 'info', 'unknown (not on wordpress.org): plugin mystery-plugin')
  );
  assert.equal(
    res.findings.some(f =>
      /fresh-plugin|errored|mu\.php|dropin|hostinger/.test(f.message)
    ),
    false
  );
});

test('a clean site has no findings', async () => {
  const res = await abandoned.run(
    makeCtx({
      shared: {
        wpUpdate: wpUpdate([item('ok-plugin')]),
        info: info({
          'plugin/ok-plugin': { state: 'ok', lastUpdated: yearsAgo(0.1) }
        })
      }
    })
  );
  assert.deepEqual(res.findings, []);
});

// prepare() reads the newest reports/*-wp-update.json and asks wordpress.org
// once per unique slug.
function mockReports(t, files, content) {
  t.mock.method(fs, 'existsSync', () => files !== null);
  t.mock.method(fs, 'readdirSync', () => files || []);
  t.mock.method(fs, 'statSync', p => ({
    mtimeMs: String(p).includes('12-02') ? 2 : 1
  }));
  t.mock.method(fs, 'readFileSync', () => content);
}

test('prepare: no reports folder or no matching report', async t => {
  mockReports(t, null, '');
  let shared = {};
  await abandoned.prepare([], shared);
  assert.equal(shared.wpUpdate, null);
  assert.equal(shared.info.size, 0);

  mockReports(t, ['notes.txt', '2026-12-01-000000-security.json'], '');
  shared = {};
  await abandoned.prepare([], shared);
  assert.equal(shared.wpUpdate, null);
});

test('prepare: an unreadable report is ignored', async t => {
  mockReports(t, ['2026-12-01-000000-wp-update.json'], 'not json');
  const shared = {};
  await abandoned.prepare([], shared);
  assert.equal(shared.wpUpdate, null);
});

test('prepare: looks every unique slug up once, recording errors per slug', async t => {
  const report = {
    results: [
      {
        site: 'a',
        plugins: { installed: [item('p1'), item('p2')] },
        themes: { installed: [item('t1')] }
      },
      { site: 'b', plugins: { installed: [item('p1')] } },
      { site: 'c' }
    ]
  };
  mockReports(
    t,
    ['2026-12-01-000000-wp-update.json', '2026-12-02-000000-wp-update.json'],
    JSON.stringify(report)
  );
  const urls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    urls.push(String(url));
    const body = String(url).includes('p2')
      ? null
      : String(url).includes('t1')
        ? { error: 'closed' }
        : { last_updated: '2026-01-02 3:04pm GMT' };
    return {
      status: body ? 200 : 502,
      json: async () => body ?? Promise.reject(new Error('x'))
    };
  });
  const shared = {};
  await abandoned.prepare([], shared);

  assert.equal(shared.wpUpdate.results.length, 3);
  assert.equal(urls.length, 3);
  assert.ok(urls.some(u => u.includes('/themes/') && u.includes('t1')));
  assert.deepEqual(shared.info.get('theme/t1'), {
    state: 'closed',
    lastUpdated: null
  });
  assert.equal(shared.info.get('plugin/p1').state, 'ok');
  assert.equal(shared.info.get('plugin/p1').lastUpdated.getUTCFullYear(), 2026);
  assert.equal(shared.info.get('plugin/p2').state, 'error');
  assert.match(shared.info.get('plugin/p2').error, /HTTP 502/);
});

test('prepare: other API errors mean unknown, bad dates mean no date', async t => {
  mockReports(
    t,
    ['2026-12-01-000000-wp-update.json'],
    JSON.stringify({
      results: [{ plugins: { installed: [item('x'), item('y')] } }]
    })
  );
  t.mock.method(globalThis, 'fetch', async url => ({
    status: 200,
    json: async () =>
      String(url).endsWith('=x')
        ? { error: 'plugin not found' }
        : { last_updated: 'not a date' }
  }));
  const shared = {};
  await abandoned.prepare([], shared);
  assert.deepEqual(shared.info.get('plugin/x'), {
    state: 'unknown',
    lastUpdated: null
  });
  assert.deepEqual(shared.info.get('plugin/y'), {
    state: 'ok',
    lastUpdated: null
  });
});

test('parseLastUpdated: understands the wordpress.org date format', () => {
  const d = abandoned.parseLastUpdated('2026-01-02 3:04pm GMT');
  assert.equal(d.toISOString(), '2026-01-02T15:04:00.000Z');
  assert.equal(
    abandoned.parseLastUpdated('2026-01-02 12:30am GMT').toISOString(),
    '2026-01-02T00:30:00.000Z'
  );
  assert.equal(
    abandoned.parseLastUpdated('2026-01-02 12:30PM GMT').toISOString(),
    '2026-01-02T12:30:00.000Z'
  );
  assert.equal(
    abandoned.parseLastUpdated('2026-01-02T10:00:00Z').toISOString(),
    '2026-01-02T10:00:00.000Z'
  );
  assert.equal(abandoned.parseLastUpdated('not a date'), null);
  assert.equal(abandoned.parseLastUpdated(undefined), null);
});
