'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// buildHtml reads the unmatched-mail registry: never the real state/ folder.
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wpm-report-'));
process.env.WPM_STATE_DIR = stateDir;
const br = require('../src/build-report');
const unmatched = require('../src/lib/unmatched');

test.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
test.beforeEach(() => fs.rmSync(unmatched.FILE, { force: true }));

const wpResult = (over = {}) => ({
  site: 'shop',
  status: 'ok',
  errors: [],
  coreUpdate: null,
  phpCompatibility: null,
  healthCheck: null,
  securityHeaders: null,
  plugins: { installed: [], available: [], updated: [], failed: [] },
  themes: { installed: [], available: [], updated: [], failed: [] },
  translations: { available: [], updated: [], remaining: [] },
  ...over
});
const wp = (...results) => ({ path: 'wp.json', data: { results } });
const actions = (data = {}) =>
  br.collectActions(
    data.wp ?? null,
    data.php ?? null,
    data.mails ?? null,
    data.dmarc ?? null,
    data.vuln ?? null,
    data.sec ?? null
  );

test('esc: escapes HTML and tolerates null', () => {
  assert.equal(
    br.esc('<a href="x">&</a>'),
    '&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;'
  );
  assert.equal(br.esc(null), '');
  assert.equal(br.esc(undefined), '');
  assert.equal(br.esc(5), '5');
});

test('parseArgs: --since, --mode, --logs', () => {
  assert.deepEqual(br.parseArgs([]), { since: 0, mode: '', logs: [] });
  const o = br.parseArgs([
    '--since',
    '2026-01-02T03:04:05Z',
    '--mode',
    'all',
    '--logs',
    'a.log,,b.log'
  ]);
  assert.equal(o.since, Date.parse('2026-01-02T03:04:05Z'));
  assert.equal(o.mode, 'all');
  assert.deepEqual(o.logs, ['a.log', 'b.log']);
  assert.equal(br.parseArgs(['--since', 'garbage']).since, 0);
});

test('collectActions: nothing to do means no actions', () => {
  assert.deepEqual(actions({ wp: wp(wpResult()) }), []);
  assert.deepEqual(actions(), []);
});

test('collectActions: WordPress site problems', () => {
  const list = actions({
    wp: wp(
      wpResult({
        errors: ['plugins: ssh timeout'],
        coreUpdate: { version: '7.0', updateType: 'major' },
        phpCompatibility: {
          outdated: true,
          phpVersion: '8.1',
          recommendedPhpVersion: '8.3',
          incompatibleItems: [
            { kind: 'plugin', name: 'old', requiresPhp: '8.4' }
          ]
        },
        healthCheck: { ok: false, httpStatus: 500, error: 'boom' },
        securityHeaders: {
          ok: false,
          error: 'timeout',
          missing: ['CSP', 'HSTS'],
          adminCsp: true
        }
      }),
      wpResult({ site: 'blog', status: 'partial' }),
      wpResult({ site: 'quiet', status: 'failed', errors: ['x'] })
    )
  });
  const text = list.join('\n');
  assert.match(text, /shop: plugins: ssh timeout/);
  assert.match(text, /shop: WordPress core update available \(7\.0, major\)/);
  assert.match(text, /shop: PHP 8\.1 is below the recommended 8\.3/);
  assert.match(text, /shop: plugin "old" requires PHP 8\.4 \(site runs 8\.1\)/);
  assert.match(text, /shop: health check failed.*\(HTTP 500\): boom/);
  assert.match(
    text,
    /could not check \(timeout\); homepage is missing CSP, HSTS; wp-login\.php sends a CSP/
  );
  assert.match(text, /Re-run: node src\/apply-headers\.js --site shop/);
  assert.match(text, /blog: some updates did not apply\./);
  // a failed site that already lists its errors is not reported twice
  assert.doesNotMatch(text, /quiet: some updates/);
});

test('collectActions: PHP bump outcomes, only skipped and failed alert', () => {
  const list = actions({
    php: {
      data: {
        sites: [
          { site: 'a', outcome: 'bumped', current: '8.2', highest: '8.4' },
          { site: 'b', outcome: 'up-to-date' },
          {
            site: 'c',
            outcome: 'skipped-compat',
            current: '8.2',
            highest: '8.4',
            reason: 'plugin x'
          },
          {
            site: 'd',
            outcome: 'skipped-compat',
            current: '8.2',
            highest: '8.4'
          },
          {
            site: 'e',
            outcome: 'failed',
            current: '8.2',
            highest: '8.4',
            error: 'HTTP 500'
          },
          { site: 'f', outcome: 'failed', current: '8.2', highest: '8.4' }
        ]
      }
    }
  });
  assert.equal(list.length, 4);
  assert.match(list[0], /c: PHP 8\.2 -> 8\.4 available but skipped: plugin x/);
  assert.match(list[1], /d: .*plugin\/theme needs review first/);
  assert.match(list[2], /e: PHP update .* failed: HTTP 500/);
  assert.match(list[3], /f: .* failed: unknown error/);
  assert.deepEqual(actions({ php: { data: { unavailable: true } } }), []);
});

test('collectActions: mails, DMARC, vulnerabilities and security alerts', () => {
  const list = actions({
    mails: {
      data: {
        mails: [
          {
            site: 'shop',
            subject: 'Hacked?',
            summary: 'look',
            actionNeeded: true
          },
          { site: null, subject: 'Core', summary: 'upd', actionNeeded: true },
          { site: 'shop', subject: 'Noise', summary: 'n', actionNeeded: false }
        ]
      }
    },
    dmarc: {
      data: {
        domains: [
          { domain: 'a.test', status: 'alert' },
          { domain: 'b.test', status: 'ok' }
        ],
        failed: [{ messageId: 'm1', error: 'bad zip' }]
      }
    },
    vuln: {
      data: {
        flagged: [
          {
            site: 'shop',
            kind: 'plugin',
            slug: 'p',
            installedVersion: '1.0',
            sources: ['CVE-1'],
            unfixed: true
          },
          {
            site: 'shop',
            kind: 'theme',
            slug: 't',
            installedVersion: '2.0',
            sources: [],
            fixedIn: '2.1'
          },
          {
            site: 'blog',
            kind: 'plugin',
            slug: 'q',
            installedVersion: '3',
            sources: []
          }
        ]
      }
    },
    sec: {
      data: {
        results: [
          {
            site: 'shop',
            check: 'admins',
            severity: 'alert',
            details: 'new admin'
          },
          { site: 'shop', check: 'tls', severity: 'warn', details: 'soon' },
          { site: 'blog', check: 'tls', severity: 'ok', details: 'fine' }
        ]
      }
    }
  });
  const text = list.join('\n');
  assert.match(text, /shop: WordPress email "Hacked\?" - look/);
  assert.match(text, /unknown site: WordPress email "Core"/);
  assert.doesNotMatch(text, /Noise/);
  assert.match(text, /DMARC a\.test: unknown sources/);
  assert.doesNotMatch(text, /b\.test/);
  assert.match(text, /DMARC: could not parse message m1 \(bad zip\)/);
  assert.match(
    text,
    /plugin "p" 1\.0 has a known vulnerability \(CVE-1\) — no fix released/
  );
  assert.match(text, /theme "t" 2\.0 .*\(see report\), fixed in 2\.1\./);
  assert.match(
    text,
    /blog: plugin "q" 3 has a known vulnerability \(see report\)\./
  );
  assert.match(text, /shop: security \(admins\) - new admin/);
  assert.doesNotMatch(text, /tls/);
});

test('securitySection: empty, tables for warn/alert, info collapsed', () => {
  assert.equal(br.securitySection(null), '');
  assert.match(br.securitySection({ data: { results: [] } }), /No results\./);
  const html = br.securitySection({
    data: {
      checks: ['admins', 'tls', 'options'],
      dryRun: true,
      results: [
        {
          site: 'shop',
          check: 'admins',
          severity: 'alert',
          details: '<b>new</b>'
        },
        { site: 'shop', check: 'tls', severity: 'warn', details: 'soon' },
        {
          site: 'shop',
          check: 'options',
          severity: 'info',
          details: 'baseline created'
        },
        {
          site: 'shop',
          check: 'options',
          severity: 'ok',
          details: 'no issues'
        },
        { site: 'blog', check: 'admins', severity: 'ok', details: 'no issues' }
      ]
    }
  });
  assert.match(html, /<h3>shop <span class="pill alert">alert<\/span>/);
  assert.match(html, /<h3>blog <span class="pill ok">ok<\/span>/);
  assert.match(html, /class="row-bad"><td>admins/);
  assert.ok(html.indexOf('>admins<') < html.indexOf('>tls<'), 'alerts first');
  assert.match(html, /&lt;b&gt;new&lt;\/b&gt;/);
  assert.doesNotMatch(html, /<b>new/);
  assert.match(html, /Details \(1\)/);
  assert.match(html, /No issues: options\./);
  assert.match(html, /No issues: admins\./);
  assert.match(html, /dry run \(baseline not updated\)/);
});

test('buildHtml: all clear versus action needed, files escaped', () => {
  const now = new Date('2026-03-04T05:06:07Z');
  const clear = br.buildHtml(
    {
      wp: wp(wpResult()),
      php: null,
      mails: null,
      dmarc: null,
      vuln: null,
      sec: null
    },
    { mode: 'all', logs: ['a<b.log'] },
    now
  );
  assert.match(clear, /^<!doctype html>/);
  assert.match(clear, /<strong>All clear<\/strong>/);
  assert.match(clear, /mode: all/);
  assert.doesNotMatch(clear, /Action needed/);
  assert.match(clear, /<li>wp\.json<\/li>/);
  assert.match(clear, /<li>a&lt;b\.log<\/li>/);

  const bad = br.buildHtml(
    {
      wp: wp(wpResult({ errors: ['<script>'] })),
      php: null,
      mails: null,
      dmarc: null,
      vuln: null,
      sec: null
    },
    { mode: '', logs: [] },
    now
  );
  assert.match(bad, /<strong>ACTION NEEDED<\/strong>/);
  assert.match(bad, /<h2>Action needed<\/h2>/);
  assert.match(bad, /mode: n\/a/);
  assert.match(bad, /&lt;script&gt;/);
  assert.doesNotMatch(bad, /<li>shop: <script>/);
});

test('buildHtml: says so when the run produced nothing', () => {
  const html = br.buildHtml(
    { wp: null, php: null, mails: null, dmarc: null, vuln: null, sec: null },
    { mode: '', logs: [] },
    new Date()
  );
  assert.match(html, /No results were produced in this run\./);
});

test('latest: newest matching file at or after --since, else null', t => {
  const files = {
    '2026-01-01-000000-wp-update.json': { mtime: 100, body: '{"v":"old"}' },
    '2026-01-02-000000-wp-update.json': { mtime: 200, body: '{"v":"new"}' },
    '2026-01-03-000000-php.json': { mtime: 300, body: '{"v":"php"}' },
    'notes-wp-update.json': { mtime: 999, body: '{"v":"nope"}' },
    '2026-01-04-000000-security.json': { mtime: 400, body: 'not json' }
  };
  t.mock.method(fs, 'existsSync', () => true);
  t.mock.method(fs, 'readdirSync', () => Object.keys(files));
  t.mock.method(fs, 'statSync', p => ({
    mtimeMs: files[p.split(/[\\/]/).pop()].mtime
  }));
  t.mock.method(fs, 'readFileSync', p => files[p.split(/[\\/]/).pop()].body);

  assert.equal(br.latest('wp-update', 0).data.v, 'new');
  assert.match(
    br.latest('wp-update', 0).path,
    /2026-01-02-000000-wp-update\.json$/
  );
  assert.equal(br.latest('wp-update', 150).data.v, 'new');
  assert.equal(br.latest('wp-update', 250), null);
  assert.equal(br.latest('php', 0).data.v, 'php');
  assert.equal(br.latest('dmarc', 0), null);
  assert.equal(br.latest('security', 0), null, 'unparseable file');
});

test('latest: no reports folder yet', t => {
  t.mock.method(fs, 'existsSync', () => false);
  assert.equal(br.latest('wp-update', 0), null);
});

test('wpSection: cards per site, PHP outcome, headers, updates', () => {
  assert.equal(br.wpSection(null, null), '');
  const site = wpResult({
    url: 'https://shop.test/',
    connected: true,
    coreUpdate: { version: '7.0' },
    healthCheck: { ok: false, httpStatus: 503, error: 'down' },
    securityHeaders: {
      ok: false,
      error: null,
      missing: ['CSP'],
      adminCsp: false
    },
    plugins: {
      installed: [],
      available: [],
      updated: [{ name: 'seo', oldVersion: '1.0', newVersion: '1.1' }],
      failed: [{ name: 'broken', status: 'error' }],
      excluded: ['pinned']
    },
    themes: { installed: [], available: [], updated: [], failed: [] },
    translations: {
      available: [],
      updated: [{ type: 'plugin', name: 'seo', language: 'es_ES' }],
      remaining: [{ type: 'core', name: 'wp', language: 'es_ES' }]
    }
  });
  const html = br.wpSection(
    wp(site, wpResult({ site: 'blog', connected: true, dryRun: true })),
    {
      data: {
        sites: [
          {
            site: 'shop',
            outcome: 'bumped',
            current: '8.2',
            newVersion: '8.4',
            cacheClear: 'cleared'
          },
          {
            site: 'blog',
            outcome: 'skipped-compat',
            current: '8.2',
            highest: '8.4',
            cacheClear: 'failed'
          }
        ]
      }
    }
  );
  assert.match(html, /Mode: update/);
  assert.match(html, /href="https:\/\/shop\.test\/wp-admin\/"/);
  assert.match(html, /Core update available: 7\.0 \(unknown\)/);
  assert.match(html, /PHP updated 8\.2 &rarr; 8\.4\./);
  assert.match(html, /Cache cleared after update/);
  assert.match(html, /Health check failed after update \(HTTP 503\): down/);
  assert.match(html, /homepage is missing CSP/);
  assert.match(html, /seo: 1\.0 &rarr; 1\.1/);
  assert.match(html, /broken: FAILED \(error\)/);
  assert.match(html, /pinned: excluded/);
  assert.match(html, /plugin\/seo \(es_ES\) updated/);
  assert.match(html, /core\/wp \(es_ES\) still pending/);
  assert.match(html, /WordPress core: up to date\./);
  assert.match(html, /skipped: compatibility review needed/);
  assert.match(html, /Cache clear failed \(informational only\)/);
  assert.match(html, /Themes: up to date\./);
});

test('wpSection: dry run lists what is available; unreachable sites show errors only', () => {
  const html = br.wpSection(
    {
      path: 'p',
      data: {
        dryRun: true,
        results: [
          wpResult({
            connected: true,
            dryRun: true,
            plugins: {
              available: [
                { name: 'seo', version: '1.0', updateVersion: '1.2' }
              ],
              updated: [],
              failed: []
            },
            translations: {
              available: [{ type: 'theme', name: 't', language: 'fr_FR' }],
              updated: [],
              remaining: []
            }
          }),
          wpResult({
            site: 'down',
            status: 'unreachable',
            errors: ['SSH timeout']
          })
        ]
      }
    },
    { data: { unavailable: true } }
  );
  assert.match(html, /Mode: dry run \(check only\)/);
  assert.match(html, /Hostinger PHP check unavailable/);
  assert.match(html, /seo: 1\.0 &rarr; 1\.2 available<\/li>/);
  assert.match(html, /theme\/t \(fr_FR\) available/);
  assert.match(html, /ERROR: SSH timeout/);
  const downCard = html.slice(html.indexOf('<h3>down'));
  assert.doesNotMatch(downCard, /core: up to date|Plugins|Themes/);
});

test('mailsSection: unavailable, empty, grouped by verdict', () => {
  assert.equal(br.mailsSection(null), '');
  assert.match(
    br.mailsSection({ data: { unavailable: true } }),
    /Gmail unavailable/
  );
  assert.match(
    br.mailsSection({ data: { label: 'wp<x>', mails: [] } }),
    /No emails under label "wp&lt;x&gt;"/
  );
  const mail = (over = {}) => ({
    threadId: 't',
    date: '2026-12-01T10:20:30Z',
    site: 'shop',
    summary: 's',
    ...over
  });
  const html = br.mailsSection({
    data: {
      trashed: ['t1'],
      mails: [
        mail({ threadId: 't1', category: 'auto-update', verdict: 'discard' }),
        mail({
          threadId: 't2',
          category: 'fatal-error',
          verdict: 'act',
          advice: 'fix it'
        }),
        mail({ threadId: 't3', category: 'brand-new', site: null }),
        mail({ threadId: 't4', kind: 'sucuri-code', verdict: 'review' })
      ]
    }
  });
  assert.match(html, /1 to act on, 2 to review, 1 safe to discard\./);
  assert.match(html, /<details><summary><strong>WordPress auto-updates/);
  assert.match(html, /PHP fatal errors \/ recovery mode/);
  assert.match(html, /No criteria defined for this category\./);
  assert.match(html, /<div class="muted">fix it<\/div>/);
  assert.match(html, /2026-12-01 10:20/);
  assert.match(html, /<td>trashed<\/td>/);
  assert.match(html, /<td>-<\/td>/);
  // act first, discard last
  assert.ok(
    html.indexOf('PHP fatal errors') < html.indexOf('WordPress auto-updates')
  );
});

test('unmatchedSection: empty registry renders nothing, recurring patterns flagged', () => {
  assert.equal(br.unmatchedSection(null), '');
  const mail = (i, subject) => ({
    threadId: 't' + i,
    date: '2026-12-0' + i + 'T10:00:00Z',
    from: 'Odd <odd@example.com>',
    subject,
    site: 'shop',
    kind: 'other'
  });
  unmatched.record(
    [mail(1, 'Weird 1'), mail(2, 'Weird 2'), mail(3, 'Other thing')],
    '2026-12-05-000000'
  );
  const html = br.unmatchedSection({
    path: '/x/2026-12-05-000000-wp-mails.json'
  });
  assert.match(html, /Unmatched emails \(rule candidates\)/);
  assert.match(
    html,
    /3 email\(s\) accumulated in \d pattern\(s\); 3 new in this run/
  );
  assert.match(html, /<span class="pill review">\+\d new<\/span>/);
  assert.match(html, /<td>(add a rule\?|watch)<\/td>/);
});

test('dmarcSection: empty, and a full report with escaped values', () => {
  assert.equal(br.dmarcSection(null), '');
  assert.match(
    br.dmarcSection({ data: { reports: [], note: 'nothing <new>' } }),
    /nothing &lt;new&gt;/
  );
  assert.match(
    br.dmarcSection({ data: { reports: [] } }),
    /No new DMARC reports\./
  );
  const html = br.dmarcSection({
    data: {
      reports: [{ org: 'g', domain: 'a.test', warnings: ['bad crc'] }],
      highlights: {
        reports: 1,
        messages: 10,
        alignedPct: null,
        rejectedOrQuarantined: 0,
        unknownSourceMessages: 2,
        dateBegin: '2026-12-01T00:00:00Z',
        dateEnd: '2026-12-02T00:00:00Z'
      },
      narrative: ['one <b>line</b>'],
      domains: [
        {
          domain: 'a.test',
          status: 'alert',
          policy: { p: 'none', pct: 100 },
          sources: [
            {
              ip: '1.2.3.4',
              ptr: null,
              sender: null,
              count: 2,
              dkimAligned: 0,
              spfAligned: 0,
              class: 'unknown'
            }
          ]
        }
      ],
      trashed: ['t1'],
      trashFailed: ['t2'],
      failed: [{ messageId: 'm' }]
    }
  });
  assert.match(html, /Covering 2026-12-01 to 2026-12-02/);
  assert.match(html, /one &lt;b&gt;line&lt;\/b&gt;/);
  assert.match(html, /<div class="stat-v">-<\/div>/);
  assert.match(html, /class="row-bad"><td>1\.2\.3\.4/);
  assert.match(
    html,
    /1 email thread\(s\) sent to trash\. 1 could not be trashed\./
  );
  assert.match(html, /1 message\(s\) could not be parsed/);
  assert.match(html, /g a\.test: bad crc/);
});

test('vulnSection: unavailable, clean, flagged with not-checked and errors', () => {
  assert.equal(br.vulnSection(null), '');
  assert.match(
    br.vulnSection({ data: { unavailable: true } }),
    /Vulnerability check unavailable\./
  );
  const clean = br.vulnSection({
    data: {
      checked: 12,
      flagged: [],
      skipped: [{ slug: '_patchstack', sites: ['a', 'b'] }]
    }
  });
  assert.match(
    clean,
    /12 unique plugin\/theme slug\(s\) checked.*none flagged/
  );
  assert.match(clean, /Not checked .*_patchstack \(a, b\)/);
  const flagged = br.vulnSection({
    data: {
      checked: 3,
      skipped: 2, // older files stored just a count
      errors: ['x: HTTP 500'],
      flagged: [
        {
          site: 's',
          kind: 'plugin',
          slug: 'p',
          installedVersion: '1',
          unfixed: true,
          sources: ['CVE-1']
        },
        {
          site: 's',
          kind: 'theme',
          slug: 't',
          installedVersion: '2',
          fixedIn: '2.1'
        },
        { site: 's', kind: 'theme', slug: 'u', installedVersion: '3' }
      ]
    }
  });
  assert.match(flagged, /3 flagged install\(s\)/);
  assert.match(flagged, /no fix released/);
  assert.match(flagged, /fixed in 2\.1/);
  assert.match(flagged, /<td>-<\/td><td><\/td>/);
  assert.match(flagged, /1 lookup error\(s\): x: HTTP 500/);
  assert.doesNotMatch(flagged, /Not checked/);
});
