'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const sc = require('../src/security-check');

const site = { name: 'demo', sshHost: '127.0.0.1', sshPort: 1 };
const noLog = () => {};
const emptyBaseline = () => ({ version: 1, sites: {} });
const withState = (check, state) => ({
  version: 1,
  sites: { demo: { [check]: { updatedAt: 'x', state } } }
});

// A check that needs no SSH, so processSite never opens a connection.
const fakeCheck = (result, over = {}) => ({
  id: 'fake',
  title: 'Fake',
  needsSsh: false,
  run: async () => result,
  ...over
});
const opts = (over = {}) => ({ dryRun: false, accept: false, ...over });
const run = (check, baseline, options) =>
  sc.processSite(site, [check], {}, baseline, options, noLog);

test('parseArgs: defaults and every flag', () => {
  assert.deepEqual(sc.parseArgs([]), {
    dryRun: false,
    accept: false,
    site: null,
    only: null
  });
  assert.deepEqual(
    sc.parseArgs(['--dry-run', '--site', 'a', '--only', 'tls,admins']),
    { dryRun: true, accept: false, site: 'a', only: ['tls', 'admins'] }
  );
  assert.equal(sc.parseArgs(['--accept']).accept, true);
});

test('parseArgs: rejects what could run for real by mistake', () => {
  assert.throws(() => sc.parseArgs(['--dryrun']), /Unknown argument/);
  assert.throws(() => sc.parseArgs(['--site']), /--site requires a value/);
  assert.throws(() => sc.parseArgs(['--only', 'nope']), /Unknown check id/);
  assert.throws(() => sc.parseArgs(['--only', 'tls,nope']), /nope/);
  assert.throws(() => sc.parseArgs(['--only']), /Unknown check id/);
  assert.throws(
    () => sc.parseArgs(['--accept', '--dry-run']),
    /cannot be combined/
  );
});

test('processSite: first real run learns the baseline silently', async () => {
  const { rows, updates } = await run(
    fakeCheck({ findings: [], snapshot: { a: 1 } }),
    emptyBaseline(),
    opts()
  );
  assert.deepEqual(updates, [{ check: 'fake', state: { a: 1 } }]);
  assert.deepEqual(
    rows.map(r => [r.severity, r.details]),
    [
      ['ok', 'no issues'],
      ['info', 'baseline created']
    ]
  );
  assert.equal(rows[0].site, 'demo');
});

test('processSite: dry run never stores a baseline', async () => {
  const { rows, updates } = await run(
    fakeCheck({ findings: [], snapshot: { a: 1 } }),
    emptyBaseline(),
    opts({ dryRun: true })
  );
  assert.deepEqual(updates, []);
  assert.match(rows.at(-1).details, /no baseline yet \(dry run/);
});

test('processSite: --accept overwrites an existing baseline', async () => {
  const { rows, updates } = await run(
    fakeCheck({ findings: [], snapshot: { a: 2 } }),
    withState('fake', { a: 1 }),
    opts({ accept: true })
  );
  assert.deepEqual(updates, [{ check: 'fake', state: { a: 2 } }]);
  assert.equal(rows.at(-1).details, 'baseline accepted');
});

test('processSite: existing baseline only advances its cursor', async () => {
  const check = fakeCheck({
    findings: [],
    snapshot: { a: 2 },
    advance: { cursor: 9 }
  });
  const real = await run(check, withState('fake', { a: 1 }), opts());
  assert.deepEqual(real.updates, [{ check: 'fake', state: { cursor: 9 } }]);
  const dry = await run(
    check,
    withState('fake', { a: 1 }),
    opts({ dryRun: true })
  );
  assert.deepEqual(dry.updates, []);
  const plain = await run(
    fakeCheck({ findings: [], snapshot: { a: 2 } }),
    withState('fake', { a: 1 }),
    opts()
  );
  assert.deepEqual(plain.updates, []);
});

test('processSite: the check receives its previous state', async () => {
  let seen;
  await run(
    fakeCheck(null, {
      run: async ctx => {
        seen = ctx;
        return { findings: [] };
      }
    }),
    withState('fake', { a: 1 }),
    opts()
  );
  assert.deepEqual(seen.baseline, { a: 1 });
  assert.equal(seen.site, site);
  assert.equal(seen.conn, null);
});

test('processSite: findings are reported, "no issues" only when below warn', async () => {
  const info = await run(
    fakeCheck({ findings: [{ severity: 'info', message: 'fyi' }] }),
    emptyBaseline(),
    opts()
  );
  assert.deepEqual(
    info.rows.map(r => r.severity),
    ['info', 'ok']
  );
  const bad = await run(
    fakeCheck({
      findings: [
        { severity: 'warn', message: 'w' },
        { severity: 'alert', message: 'a' }
      ]
    }),
    emptyBaseline(),
    opts()
  );
  assert.deepEqual(
    bad.rows.map(r => r.severity),
    ['warn', 'alert']
  );
});

test('processSite: a check that throws becomes an alert, the rest still run', async () => {
  const boom = fakeCheck(null, {
    id: 'boom',
    run: async () => {
      throw new Error('kaput');
    }
  });
  const fine = fakeCheck({ findings: [] }, { id: 'fine' });
  const { rows } = await sc.processSite(
    site,
    [boom, fine],
    {},
    emptyBaseline(),
    opts(),
    noLog
  );
  assert.deepEqual(rows[0], {
    site: 'demo',
    check: 'boom',
    severity: 'alert',
    details: 'check failed: kaput'
  });
  assert.ok(rows.some(r => r.check === 'fine' && r.severity === 'ok'));
});

test('processSite: SSH setup failure alerts for SSH checks only', async () => {
  const remote = fakeCheck({ findings: [] }, { id: 'remote', needsSsh: true });
  const local = fakeCheck({ findings: [] }, { id: 'local' });
  const { rows } = await sc.processSite(
    site,
    [remote, local],
    {},
    emptyBaseline(),
    opts(),
    noLog
  );
  const alert = rows.find(r => r.check === 'remote');
  assert.equal(alert.severity, 'alert');
  assert.match(alert.details, /check not run: No credentials for site/);
  assert.ok(rows.some(r => r.check === 'local' && r.severity === 'ok'));
});

test('processSite: passes the shared data of that check', async () => {
  let shared;
  await sc.processSite(
    site,
    [
      fakeCheck(null, {
        run: async ctx => {
          shared = ctx.shared;
          return { findings: [] };
        }
      })
    ],
    { fake: { domains: 1 } },
    emptyBaseline(),
    opts(),
    noLog
  );
  assert.deepEqual(shared, { domains: 1 });
});

test('printSummary: worst severity per site, warn and alert listed', t => {
  const lines = [];
  t.mock.method(console, 'log', (...a) => lines.push(a.join(' ')));
  sc.printSummary([
    { site: 'a', check: 'tls', severity: 'ok', details: 'no issues' },
    { site: 'a', check: 'admins', severity: 'alert', details: 'new admin' },
    { site: 'a', check: 'options', severity: 'info', details: 'x' },
    { site: 'b', check: 'tls', severity: 'warn', details: 'expires soon' },
    { site: 'c', check: 'tls', severity: 'ok', details: 'no issues' }
  ]);
  const out = lines.join('\n');
  assert.match(out, /a: alert \(1 alert, 0 warn, 1 info\)/);
  assert.match(out, /\[alert\] admins: new admin/);
  assert.match(out, /b: warn \(0 alert, 1 warn, 0 info\)/);
  assert.match(out, /c: ok/);
  assert.doesNotMatch(out, /no issues/);
});
