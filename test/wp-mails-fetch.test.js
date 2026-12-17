'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  classify,
  findSite,
  noteBulkChanges
} = require('../src/wp-mails-fetch');

const mail = (subject, text = '', from = 'wordpress@demo.test') => ({
  subject,
  text,
  from
});

// [name, mail, expected category, expected verdict]
const CASES = [
  [
    'Wordfence: only plugin updates pending',
    mail(
      '[Wordfence Alert] Problems found on demo.test',
      '* El plugin "Acme" necesita una actualización.\n* Plugin "Beta" needs an update'
    ),
    'wordfence-updates',
    'discard'
  ],
  [
    'Wordfence: problems beyond updates',
    mail(
      '[Wordfence Alert] Problems found on demo.test',
      '* File appears to be malicious: wp-content/x.php'
    ),
    'wordfence-issues',
    'act'
  ],
  [
    'Wordfence: problems with no list of issues',
    mail('Wordfence - problem found', 'see dashboard'),
    'wordfence-issues',
    'act'
  ],
  [
    'Sucuri: content edited by a scheduled task',
    mail(
      'Sucuri Alert, demo.test, post was updated',
      'Event: Post was updated\nIP Address: 203.0.113.9\nMessage: Llar_digest_day updated'
    ),
    'sucuri-content',
    'discard'
  ],
  [
    'Sucuri: content edited from a local process',
    mail(
      'Sucuri Alert, demo.test, page',
      'Event: Page was updated\nIP Address: 127.0.0.1\nMessage: x'
    ),
    'sucuri-content',
    'discard'
  ],
  [
    'Sucuri: content edited from a remote IP',
    mail(
      'Sucuri Alert, demo.test, page',
      'Event: Page was updated\nIP Address: 203.0.113.9\nMessage: x'
    ),
    'sucuri-content',
    'review'
  ],
  [
    'Sucuri: code change from a local process',
    mail(
      'Sucuri Alert, demo.test, plugin',
      'Event: Plugin was activated\nIP Address: 127.0.0.1\nMessage: acme'
    ),
    'sucuri-code',
    'review'
  ],
  [
    'Sucuri: plugin installed from a remote IP',
    mail(
      'Sucuri Alert, demo.test, plugin',
      'Event: Plugin was installed\nIP Address: 203.0.113.9\nMessage: evil'
    ),
    'sucuri-code',
    'act'
  ],
  [
    'Sucuri: plugin updated from a remote IP',
    mail(
      'Sucuri Alert, demo.test, plugin',
      'Event: Plugin was updated\nIP Address: 203.0.113.9\nMessage: acme'
    ),
    'sucuri-code',
    'review'
  ],
  [
    'Sucuri: other security events',
    mail('Sucuri Alert, demo.test, login', 'Event: User authentication failed'),
    'sucuri-security',
    'act'
  ],
  [
    'Sucuri in Spanish',
    mail('Alerta de Sucuri, demo.test', 'Event: Something'),
    'sucuri-security',
    'act'
  ],
  [
    'TrustedSite: traffic recap',
    mail(
      'Your site summary for demo.test',
      '1,234 visits this month',
      'no-reply@trustedsite.com'
    ),
    'trustedsite-summary',
    'discard'
  ],
  [
    'TrustedSite: summary mentioning a problem',
    mail(
      'Your site summary for demo.test',
      'Warning: certificate has expired',
      'no-reply@trustedsite.com'
    ),
    'trustedsite-summary',
    'review'
  ],
  [
    'WP Mail SMTP weekly digest',
    mail(
      'Your Weekly WP Mail SMTP Summary for demo.test',
      'Total emails 1.234\nLast week 56'
    ),
    'wp-mail-smtp-summary',
    'discard'
  ],
  [
    'Login summary: distributed brute force',
    mail(
      'Weekly security summary',
      'Lockouts: 0\nFailed login attempts: 450\nThreat Level: Low'
    ),
    'login-summary',
    'review'
  ],
  [
    'Login summary: high threat with lockouts',
    mail(
      'Weekly security summary',
      'Lockouts: 12\nFailed login attempts: 30\nThreat Level: High'
    ),
    'login-summary',
    'review'
  ],
  [
    'Login summary: background noise',
    mail(
      'Weekly security summary',
      'Lockouts: 3\nFailed login attempts: 30\nThreat Level: Low'
    ),
    'login-summary',
    'discard'
  ],
  [
    'Wordfence admin login',
    mail(
      '[Wordfence Alert] Acceso de administración en demo.test',
      'usuario con nombre de usuario "ana"\nIP del usuario: 203.0.113.9\nUbicación del usuario: Rosario, AR'
    ),
    'wordfence-admin-login',
    'review'
  ],
  [
    'Fatal error / recovery mode',
    mail('Your Site is Experiencing a Technical Issue', 'recovery mode link'),
    'fatal-error',
    'act'
  ],
  [
    'Admin email change',
    mail('[demo.test] Cambio de correo electrónico del administrador'),
    'admin-notice',
    'act'
  ],
  [
    'Automatic update notice',
    mail('[demo.test] Your site has been updated to WordPress 6.5.2'),
    'auto-update',
    'discard'
  ],
  [
    'Anything else needs a human',
    mail('Totally unrelated newsletter'),
    'other',
    'review'
  ]
];

for (const [name, input, category, verdict] of CASES) {
  test(`classify: ${name}`, () => {
    const out = classify(input);
    assert.equal(out.category, category);
    assert.equal(out.verdict, verdict);
    assert.equal(out.actionNeeded, verdict === 'act');
    assert.ok(out.advice.length > 0);
  });
}

test('classify: Wordfence issues are summarized one per bullet', () => {
  const out = classify(
    mail('Wordfence problems found', '* First issue\n* Second &amp; issue')
  );
  assert.equal(out.summary, 'Wordfence: First issue; Second & issue');
});

test('classify: the summary is clipped to 320 characters', () => {
  const out = classify(mail('x'.repeat(400)));
  assert.equal(out.summary.length, 320);
  assert.ok(out.summary.endsWith('…'));
});

const wordfenceActivity = lines =>
  classify(mail('Actividad de Wordfence en demo.test', lines.join('\n')));

test('Wordfence weekly activity: a quiet week is discarded', () => {
  const out = wordfenceActivity([
    'Bloqueado por Regla de firewall',
    'Archivos modificados recientemente',
    'December 3, 2026',
    'wp-content/languages/es_ES.po',
    'wp-content/cache/x.html',
    'Los 10 principales inicios de sesión fallidos',
    'ana',
    '2',
    'No'
  ]);
  assert.equal(out.category, 'wordfence-activity');
  assert.equal(out.verdict, 'discard');
  assert.match(
    out.summary,
    /1 blocked attack\(s\) \(Regla de firewall\), 2 recently modified file\(s\), 0 failed login/
  );
});

test('Wordfence weekly activity: code in uploads or core is an act', () => {
  const out = wordfenceActivity([
    'Recently modified files',
    'December 3, 2026, 10:00',
    'wp-content/uploads/2026/shell.php',
    'wp-includes/version.php'
  ]);
  assert.equal(out.verdict, 'act');
  assert.match(
    out.advice,
    /Code files in uploads\/core: wp-content\/uploads\/2026\/shell\.php \(December 3, 10:00\)/
  );
});

test('Wordfence weekly activity: sensitive but not critical files are a review', () => {
  const out = wordfenceActivity([
    'Recently modified files',
    'December 3, 2026',
    'wp-content/plugins/acme/acme.php'
  ]);
  assert.equal(out.verdict, 'review');
  assert.match(out.advice, /Sensitive files changed/);
});

test('Wordfence weekly activity: long lists are truncated and extra signals add up', () => {
  const files = Array.from(
    { length: 8 },
    (_, i) => `wp-content/plugins/p${i}/a.php`
  );
  const out = wordfenceActivity([
    'Recently modified files',
    'December 3, 2026',
    ...files,
    'wp-content/uploads/wc-logs/fatal-errors-2026.log',
    'Top 10 failed logins',
    'ana',
    '12',
    'Yes'
  ]);
  assert.match(out.advice, /\+2 more/);
  assert.match(out.advice, /WooCommerce logged fatal errors/);
  assert.match(out.advice, /12 failed logins on a username that exists/);
});

test('findSite: matches by domain or by site name, case-insensitively', () => {
  const sites = [
    { name: 'Shop', domain: 'shop.test' },
    { name: 'blog', domain: null }
  ];
  assert.equal(findSite(sites, 'Alert for SHOP.test'), 'Shop');
  assert.equal(findSite(sites, 'my BLOG is down'), 'blog');
  assert.equal(findSite(sites, 'nothing'), null);
});

test('noteBulkChanges: the same code change on several sites within minutes', () => {
  const m = (site, minute) => ({
    category: 'sucuri-code',
    summary: 'Sucuri: Plugin was updated — acme',
    site,
    date: `2026-12-01T10:${minute}:00Z`,
    advice: 'Check.'
  });
  const mails = [
    m('a', '00'),
    m('b', '05'),
    m('c', '10'),
    { category: 'other', advice: 'x' }
  ];
  noteBulkChanges(mails);
  assert.match(mails[0].advice, /Same change on 3 sites/);
  assert.equal(mails[3].advice, 'x');

  // Too far apart, or a single site: untouched.
  const spread = [m('a', '00'), m('b', '50')];
  noteBulkChanges(spread);
  assert.equal(spread[0].advice, 'Check.');
  const single = [m('a', '00'), m('a', '01')];
  noteBulkChanges(single);
  assert.equal(single[0].advice, 'Check.');
});
