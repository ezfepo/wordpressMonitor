'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { fakeConn } = require('./helpers');

// processSite() opens its own SSH connection: swap ssh2's Client for a fake
// before src/lib/ssh.js destructures it.
class FakeClient extends EventEmitter {
  static failWith = null;
  static inner = null;
  static ended = 0;
  connect() {
    setImmediate(() =>
      FakeClient.failWith
        ? this.emit('error', new Error(FakeClient.failWith))
        : this.emit('ready')
    );
    return this;
  }
  exec(command, callback) {
    return FakeClient.inner.exec(command, callback);
  }
  end() {
    FakeClient.ended++;
  }
}
require('ssh2').Client = FakeClient;

const up = require('../src/update-plugins');

const part = (rows, code = 0, stderr = '') => ({
  code,
  stdout: JSON.stringify(rows),
  stderr
});
const STATE_MARKER = '@@WPMONITOR@@';

// A healthy `wp eval` state; override any part.
const state = (over = {}) => ({
  php: '8.3.1',
  plugin: part([]),
  theme: part([]),
  langCore: part([]),
  langPlugin: part([]),
  langTheme: part([]),
  core: part([]),
  ...over
});

// ---- pure helpers -----------------------------------------------------------

test('parseArgs: flags, --site value and unknown arguments', () => {
  assert.deepEqual(up.parseArgs([]), { dryRun: false, site: null });
  assert.deepEqual(up.parseArgs(['--dry-run', '--site', 'shop']), {
    dryRun: true,
    site: 'shop'
  });
  assert.throws(() => up.parseArgs(['--site']), /--site requires a value/);
  assert.throws(() => up.parseArgs(['--dryrun']), /Unknown argument: --dryrun/);
});

test('truncateOutput prefers stderr and caps at 500 characters', () => {
  assert.equal(up.truncateOutput({ stdout: ' out ', stderr: '' }), 'out');
  assert.equal(up.truncateOutput({ stdout: 'out', stderr: 'err' }), 'err');
  assert.equal(
    up.truncateOutput({ stdout: 'x'.repeat(900), stderr: '' }).length,
    500
  );
});

test('compareVersions: numeric segments, missing ones are 0', () => {
  assert.equal(up.compareVersions('8.10', '8.9'), 1);
  assert.equal(up.compareVersions('8.1', '8.1.0'), 0);
  assert.equal(up.compareVersions('7.4', '8.1'), -1);
});

test('readPart: parses JSON around notices and reports failures', () => {
  const s = state({
    plugin: { code: 0, stdout: 'Notice\n[{"name":"a"}]', stderr: '' }
  });
  assert.deepEqual(up.readPart(s, 'plugin', 'plugin list'), [{ name: 'a' }]);
  assert.throws(
    () =>
      up.readPart(
        state({ plugin: { code: 2, stdout: '', stderr: 'boom' } }),
        'plugin',
        'plugin list'
      ),
    /wp plugin list failed \(exit 2\): boom/
  );
  assert.throws(
    () => up.readPart({ failed: 'eval died' }, 'plugin', 'x'),
    /eval died/
  );
});

test('getPhpVersion validates the value', () => {
  assert.equal(up.getPhpVersion({ php: ' 8.3.1\n' }), '8.3.1');
  assert.throws(
    () => up.getPhpVersion({ php: 'PHP Warning' }),
    /Unexpected PHP_VERSION output/
  );
  assert.throws(() => up.getPhpVersion({ failed: 'down' }), /down/);
});

test('checkCoreUpdate: null when current, details when available', () => {
  assert.equal(up.checkCoreUpdate(state()), null);
  assert.deepEqual(
    up.checkCoreUpdate(
      state({
        core: part([
          {
            version: '6.9',
            update_type: 'major',
            package_url: 'https://x/y.zip'
          }
        ])
      })
    ),
    { version: '6.9', updateType: 'major', packageUrl: 'https://x/y.zip' }
  );
  assert.deepEqual(
    up.checkCoreUpdate(state({ core: part([{ version: '6.9' }]) })),
    {
      version: '6.9',
      updateType: null,
      packageUrl: null
    }
  );
});

test('checkPhpCompatibility: outdated PHP and plugins that need newer PHP', () => {
  const none = { plugin: [], theme: [] };
  assert.equal(up.checkPhpCompatibility('8.3.1', none), null);
  assert.deepEqual(up.checkPhpCompatibility('7.4.33', none), {
    phpVersion: '7.4.33',
    recommendedPhpVersion: '8.1',
    outdated: true,
    incompatibleItems: []
  });
  const res = up.checkPhpCompatibility('8.1.0', {
    plugin: [
      { name: 'new', status: 'active', requires_php: '8.2' },
      { name: 'fine', status: 'active', requires_php: '7.4' }
    ],
    theme: [{ name: 'themey', status: 'inactive', requires_php: '8.4' }]
  });
  assert.equal(res.outdated, false);
  assert.deepEqual(res.incompatibleItems, [
    { kind: 'plugin', name: 'new', status: 'active', requiresPhp: '8.2' },
    { kind: 'theme', name: 'themey', status: 'inactive', requiresPhp: '8.4' }
  ]);
});

test('translationsFromState: core, plugin and theme language packs', () => {
  const s = state({
    langCore: part([{ language: 'es_AR' }]),
    langPlugin: part([{ plugin: 'acme', language: 'es_AR' }]),
    langTheme: part([{ theme: 'twenty', language: 'fr_FR' }])
  });
  assert.deepEqual(up.translationsFromState(s), [
    { type: 'core', name: 'core', language: 'es_AR' },
    { type: 'plugin', name: 'acme', language: 'es_AR' },
    { type: 'theme', name: 'twenty', language: 'fr_FR' }
  ]);
});

test('readSiteState: marker parsing and every failure mode', async () => {
  const ok = fakeConn(() => ({
    stdout: `noise${STATE_MARKER}${JSON.stringify(state())}${STATE_MARKER}`
  }));
  const site = { wpPath: '/home/u/domains/demo.test/public_html' };
  assert.equal((await up.readSiteState(ok, site)).php, '8.3.1');

  const failing = await up.readSiteState(
    fakeConn(() => ({ code: 1, stderr: 'fatal' })),
    site
  );
  assert.match(failing.failed, /failed \(exit 1\): fatal/);

  const garbage = await up.readSiteState(
    fakeConn(() => ({ stdout: `${STATE_MARKER}{oops${STATE_MARKER}` })),
    site
  );
  assert.match(garbage.failed, /unreadable output/);

  const broken = await up.readSiteState(
    { exec: (_c, cb) => cb(new Error('closed')) },
    site
  );
  assert.match(broken.failed, /wp eval \(read state\) failed: closed/);
});

test('computeStatus: every branch', () => {
  const base = () => ({
    plugins: { updated: [], failed: [] },
    themes: { updated: [], failed: [] },
    translations: { updated: [], remaining: [] },
    errors: [],
    coreUpdate: null,
    phpCompatibility: null,
    healthCheck: null,
    securityHeaders: null
  });
  assert.equal(up.computeStatus(base()), 'ok');

  let r = base();
  r.errors = ['x'];
  assert.equal(up.computeStatus(r), 'failed');
  r.plugins.updated = [{}];
  assert.equal(up.computeStatus(r), 'partial');

  for (const set of [
    x => (x.plugins.failed = [{}]),
    x => (x.themes.failed = [{}]),
    x => (x.translations.remaining = [{}])
  ]) {
    r = base();
    set(r);
    assert.equal(up.computeStatus(r), 'partial');
  }
  for (const set of [
    x => (x.coreUpdate = { version: '6.9' }),
    x => (x.phpCompatibility = { outdated: true }),
    x => (x.healthCheck = { ok: false }),
    x => (x.securityHeaders = { ok: false })
  ]) {
    r = base();
    set(r);
    assert.equal(up.computeStatus(r), 'attention-needed');
  }
  r = base();
  r.healthCheck = { ok: true };
  r.securityHeaders = { ok: true };
  assert.equal(up.computeStatus(r), 'ok');
});

test('describeSecurityHeaders: lists every problem', () => {
  const text = up.describeSecurityHeaders({
    error: 'timeout',
    missing: ['x-frame-options', 'content-security-policy'],
    adminCsp: true
  });
  assert.match(text, /could not check \(timeout\)/);
  assert.match(
    text,
    /homepage is missing x-frame-options, content-security-policy/
  );
  assert.match(text, /wp-login\.php sends a CSP/);
  assert.match(text, /apply-headers\.js --site <name>/);
});

// ---- network checks ---------------------------------------------------------

const withHeaders = (headers, status = 200, body = 'ok') =>
  new Response(body, { status, headers });
const ALL_HEADERS = {
  'content-security-policy': "default-src 'self'",
  'strict-transport-security': 'max-age=1',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'SAMEORIGIN'
};

test('checkSiteHealth: ok, HTTP error, critical-error page and network failure', async t => {
  t.mock.method(globalThis, 'fetch', async () => withHeaders({}, 200, 'hello'));
  assert.deepEqual(await up.checkSiteHealth('https://demo.test'), {
    ok: true,
    httpStatus: 200,
    error: null
  });

  t.mock.method(globalThis, 'fetch', async () => withHeaders({}, 503, 'down'));
  assert.deepEqual(await up.checkSiteHealth('https://demo.test'), {
    ok: false,
    httpStatus: 503,
    error: null
  });

  t.mock.method(globalThis, 'fetch', async () =>
    withHeaders({}, 200, 'There has been a critical error on this website')
  );
  assert.deepEqual(await up.checkSiteHealth('https://demo.test'), {
    ok: false,
    httpStatus: 200,
    error: 'WordPress critical-error page'
  });

  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('ECONNRESET');
  });
  assert.deepEqual(await up.checkSiteHealth('https://demo.test'), {
    ok: false,
    httpStatus: null,
    error: 'ECONNRESET'
  });
});

test('checkSecurityHeaders: required headers, CSP on wp-login and errors', async t => {
  const route = (home, login) =>
    t.mock.method(globalThis, 'fetch', async url =>
      String(url).endsWith('/wp-login.php') ? login : home
    );

  route(withHeaders(ALL_HEADERS), withHeaders({}));
  assert.deepEqual(await up.checkSecurityHeaders('https://demo.test/'), {
    ok: true,
    missing: [],
    adminCsp: false,
    error: null
  });

  route(withHeaders({ 'x-frame-options': 'DENY' }), withHeaders({}));
  const missing = await up.checkSecurityHeaders('https://demo.test');
  assert.equal(missing.ok, false);
  assert.deepEqual(missing.missing, [
    'content-security-policy',
    'strict-transport-security',
    'x-content-type-options'
  ]);

  route(
    withHeaders(ALL_HEADERS),
    withHeaders({ 'content-security-policy': "default-src 'self'" })
  );
  assert.equal(
    (await up.checkSecurityHeaders('https://demo.test')).adminCsp,
    true
  );

  route(
    withHeaders(ALL_HEADERS),
    withHeaders({ 'content-security-policy': 'upgrade-insecure-requests' })
  );
  assert.equal((await up.checkSecurityHeaders('https://demo.test')).ok, true);

  route(
    withHeaders(ALL_HEADERS),
    withHeaders({ 'content-security-policy': "default-src 'self'" }, 404)
  );
  assert.equal(
    (await up.checkSecurityHeaders('https://demo.test')).adminCsp,
    false
  );

  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('dns');
  });
  assert.deepEqual(await up.checkSecurityHeaders('https://demo.test'), {
    ok: false,
    missing: [],
    adminCsp: false,
    error: 'dns'
  });
});

// ---- processSite end to end -------------------------------------------------

const SITE = {
  name: 'demo',
  sshHost: 'example.test',
  sshUser: 'u1',
  sshPassword: 'pw',
  wpPath: '/home/u1/domains/demo.test/public_html'
};

// Remote WP-CLI that answers the combined read and the update commands.
function wpServer({ read, updates = {}, afterUpdate = {} }) {
  const answered = [];
  return {
    answered,
    conn: fakeConn(command => {
      answered.push(command);
      if (command.includes(STATE_MARKER)) {
        return {
          stdout: `${STATE_MARKER}${JSON.stringify(read)}${STATE_MARKER}`
        };
      }
      const key = Object.keys(updates).find(k => command.includes(k));
      if (key) return updates[key];
      const after = Object.keys(afterUpdate).find(k => command.includes(k));
      return after ? afterUpdate[after] : { stdout: '[]' };
    })
  };
}

function mockWeb(t, { headers = ALL_HEADERS, homeBody = 'hello' } = {}) {
  t.mock.method(globalThis, 'fetch', async url =>
    String(url).endsWith('/wp-login.php')
      ? withHeaders({})
      : withHeaders(headers, 200, homeBody)
  );
}

test.beforeEach(() => {
  FakeClient.failWith = null;
  FakeClient.ended = 0;
});

test('processSite: missing credentials fail before connecting', async () => {
  const site = { ...SITE, sshPassword: undefined };
  const res = await up.processSite(site, { dryRun: true });
  assert.equal(res.status, 'failed');
  assert.equal(res.connected, false);
  assert.match(res.errors[0], /No credentials/);
});

test('processSite: an SSH failure is "unreachable"', async () => {
  FakeClient.failWith = 'connect ETIMEDOUT';
  const res = await up.processSite(SITE, { dryRun: true });
  assert.equal(res.status, 'unreachable');
  assert.match(res.errors[0], /SSH connection failed: connect ETIMEDOUT/);
});

test('processSite dry run: reports what is available and changes nothing', async t => {
  mockWeb(t);
  const server = wpServer({
    read: state({
      plugin: part([
        {
          name: 'acme',
          status: 'active',
          version: '1.0',
          update: 'available',
          update_version: '1.1',
          requires_php: ''
        },
        {
          name: 'skipme',
          status: 'active',
          version: '2.0',
          update: 'available',
          update_version: '2.1'
        },
        { name: 'steady', status: 'inactive', version: '3.0', update: 'none' }
      ]),
      theme: part([
        { name: 'twenty', status: 'active', version: '1.0', update: 'none' }
      ]),
      langCore: part([{ language: 'es_AR' }])
    })
  });
  FakeClient.inner = server.conn;
  const progress = [];
  const res = await up.processSite(
    { ...SITE, excludePlugins: ['skipme'] },
    { dryRun: true },
    p => progress.push(p)
  );

  assert.equal(res.status, 'ok');
  assert.equal(res.connected, true);
  assert.equal(res.url, 'https://demo.test');
  assert.deepEqual(res.plugins.available, [
    { name: 'acme', version: '1.0', updateVersion: '1.1' },
    { name: 'skipme', version: '2.0', updateVersion: '2.1' }
  ]);
  assert.deepEqual(res.plugins.excluded, ['skipme']);
  assert.equal(res.plugins.installed.length, 3);
  assert.deepEqual(res.translations.available, [
    { type: 'core', name: 'core', language: 'es_AR' }
  ]);
  assert.equal(res.healthCheck, null);
  assert.equal(res.securityHeaders.ok, true);
  assert.equal(
    server.answered.some(c => / update /.test(c)),
    false
  );
  assert.equal(FakeClient.ended, 1);
  assert.deepEqual(progress.slice(0, 3), ['connecting', 'reading', 'plugins']);
});

test('processSite real run: applies updates, re-reads translations, checks health', async t => {
  mockWeb(t);
  const server = wpServer({
    read: state({
      plugin: part([
        {
          name: 'acme',
          status: 'active',
          version: '1.0',
          update: 'available',
          update_version: '1.1'
        },
        {
          name: 'broken',
          status: 'active',
          version: '1.0',
          update: 'available',
          update_version: '1.1'
        }
      ]),
      langCore: part([{ language: 'es_AR' }])
    }),
    updates: {
      "update 'acme'": {
        code: 1,
        stdout: JSON.stringify([
          {
            name: 'acme',
            old_version: '1.0',
            new_version: '1.1',
            status: 'Updated'
          },
          {
            name: 'broken',
            old_version: '1.0',
            new_version: '1.1',
            status: 'Error'
          }
        ])
      }
    },
    afterUpdate: {
      'language core list': { stdout: JSON.stringify([{ language: 'es_AR' }]) },
      'language plugin list': {
        stdout: JSON.stringify([{ plugin: 'acme', language: 'es_AR' }])
      }
    }
  });
  FakeClient.inner = server.conn;
  const res = await up.processSite(SITE, { dryRun: false });

  assert.deepEqual(
    res.plugins.updated.map(u => u.name),
    ['acme']
  );
  assert.deepEqual(
    res.plugins.failed.map(u => u.name),
    ['broken']
  );
  // The language list is re-read after a plugin update; the core pack stayed pending.
  assert.deepEqual(
    res.translations.remaining.map(r => `${r.type}:${r.name}`),
    ['core:core', 'plugin:acme']
  );
  assert.deepEqual(res.translations.updated, []);
  assert.deepEqual(res.healthCheck, { ok: true, httpStatus: 200, error: null });
  assert.equal(res.status, 'partial');
});

test('processSite: one failing category does not stop the others', async t => {
  mockWeb(t);
  FakeClient.inner = wpServer({
    read: state({
      plugin: part([], 2, 'plugin list exploded'),
      core: part([{ version: '6.9', update_type: 'minor' }])
    })
  }).conn;
  const res = await up.processSite(SITE, { dryRun: true });
  assert.match(
    res.errors[0],
    /^plugins: wp plugin list failed \(exit 2\): plugin list exploded/
  );
  assert.equal(res.coreUpdate.version, '6.9');
  assert.equal(res.status, 'failed');
});

test('processSite: PHP and security-header problems need attention', async t => {
  mockWeb(t, { headers: { 'x-frame-options': 'DENY' } });
  FakeClient.inner = wpServer({ read: state({ php: '7.4.33' }) }).conn;
  const res = await up.processSite(SITE, { dryRun: true });
  assert.equal(res.phpCompatibility.outdated, true);
  assert.equal(res.securityHeaders.ok, false);
  assert.equal(res.status, 'attention-needed');
});

test('processSite: a site with no derivable URL skips the web checks', async t => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('should not be called');
  });
  FakeClient.inner = wpServer({ read: state() }).conn;
  const res = await up.processSite(
    { ...SITE, wpPath: '/var/www/html' },
    { dryRun: true }
  );
  assert.equal(res.url, null);
  assert.equal(res.securityHeaders, null);
  assert.equal(res.status, 'ok');
});

// ---- report -----------------------------------------------------------------

test('buildMarkdownReport: dry run, update run, alerts and errors', () => {
  const when = new Date('2026-12-17T15:00:00Z');
  const section = over => ({
    installed: [],
    available: [],
    updated: [],
    failed: [],
    excluded: [],
    ...over
  });
  const dry = {
    site: 'shop',
    host: 'h1',
    status: 'attention-needed',
    connected: true,
    errors: ['php: odd'],
    coreUpdate: { version: '6.9', updateType: null },
    phpCompatibility: {
      phpVersion: '7.4.33',
      recommendedPhpVersion: '8.1',
      outdated: true,
      incompatibleItems: [
        { kind: 'plugin', name: 'new', status: 'active', requiresPhp: '8.2' }
      ]
    },
    healthCheck: { ok: false, httpStatus: 500, error: 'boom' },
    securityHeaders: {
      ok: false,
      error: null,
      missing: ['x-frame-options'],
      adminCsp: false
    },
    plugins: section({
      available: [{ name: 'acme', version: '1.0', updateVersion: null }],
      excluded: ['skip']
    }),
    themes: section(),
    translations: {
      available: [
        { type: 'core', name: 'core', language: 'es_AR' },
        { type: 'plugin', name: 'a', language: 'fr' }
      ],
      updated: [],
      remaining: []
    }
  };
  const md = up.buildMarkdownReport([dry], { dryRun: true }, when);
  assert.match(md, /^# wordpressMonitor update report — 20\d\d-\d\d-\d\d /);
  assert.match(md, /Mode: dry run \(check only\)/);
  assert.match(md, /## shop \(h1\) — attention-needed/);
  assert.match(md, /- ERROR: php: odd/);
  assert.match(md, /core update available: 6\.9 \(unknown update\)/);
  assert.match(md, /PHP version 7\.4\.33 is below the recommended 8\.1/);
  assert.match(md, /plugin "new" \(active\) requires PHP 8\.2/);
  assert.match(md, /health check failed after update \(HTTP 500\): boom/);
  assert.match(md, /security headers — homepage is missing x-frame-options/);
  assert.match(md, /Plugins: 1 update\(s\) available:\n {2}- acme: 1\.0 → \?/);
  assert.match(md, /Plugins: skipped skip \(excluded in sites.json\)/);
  assert.match(md, /Themes: up to date\./);
  assert.match(
    md,
    /Translations: 2 update\(s\) available:\n {2}- core \(es_AR\)\n {2}- plugin a \(fr\)/
  );

  const real = {
    ...dry,
    status: 'partial',
    errors: [],
    coreUpdate: null,
    phpCompatibility: null,
    healthCheck: { ok: true, httpStatus: 200, error: null },
    securityHeaders: { ok: true },
    plugins: section({
      updated: [{ name: 'acme', oldVersion: '1.0', newVersion: '1.1' }],
      failed: [
        { name: 'bad', oldVersion: '1.0', newVersion: null, status: 'Error' }
      ]
    }),
    translations: {
      available: [{}],
      updated: [{ type: 'core', name: 'core', language: 'es_AR' }],
      remaining: [{ type: 'theme', name: 't', language: 'fr' }]
    }
  };
  const md2 = up.buildMarkdownReport(
    [
      real,
      {
        ...real,
        connected: false,
        site: 'down',
        status: 'unreachable',
        errors: ['SSH connection failed']
      }
    ],
    { dryRun: false },
    when
  );
  assert.match(md2, /Mode: update/);
  assert.match(md2, /WordPress core: up to date\./);
  assert.match(md2, /PHP compatibility: OK\./);
  assert.match(md2, /Health check: OK \(HTTP 200\)\./);
  assert.match(md2, /Security headers: OK\./);
  assert.match(md2, /Plugins: updated acme: 1\.0 → 1\.1/);
  assert.match(md2, /Plugins: FAILED to update bad \(1\.0 → \?\): Error/);
  assert.match(md2, /Translations: updated core \(es_AR\)/);
  assert.match(md2, /Translations: still pending after update: theme t \(fr\)/);
  assert.match(
    md2,
    /## down \(h1\) — unreachable\n\n- ERROR: SSH connection failed\n$/
  );
});
