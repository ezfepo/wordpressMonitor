'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const integrity = require('../../src/lib/security/integrity');
const { fakeConn, makeCtx, has, severities } = require('../helpers');

const OK = { code: 0, stdout: '', stderr: '' };

// Routes each remote command to a canned answer; unknown commands are empty.
function server(answers = {}) {
  return fakeConn(command => {
    const key = Object.keys(answers).find(k => command.includes(k));
    return key ? answers[key] : OK;
  });
}

const ls = (mu, content) => ({
  stdout: `${mu.join('\n')}\n@@\n${content.join('\n')}\n`
});

const run = (answers, over = {}) =>
  integrity.run(makeCtx({ conn: server(answers), ...over }));

test('a clean site: checksums ok, nothing else to report', async () => {
  const res = await run({
    'plugin verify-checksums': { code: 0, stdout: '[]', stderr: '' },
    'ls -1A wp-content/mu-plugins': ls(['index.php'], ['plugins', 'index.php'])
  });
  assert.ok(has(res, 'ok', 'core checksums verified'));
  assert.ok(has(res, 'ok', 'plugin checksums verified'));
  assert.ok(has(res, 'info', 'mu-plugins: index.php; drop-ins: none'));
  assert.deepEqual(
    severities(res).filter(s => s !== 'ok' && s !== 'info'),
    []
  );
  assert.deepEqual(res.snapshot, { muPlugins: ['index.php'], dropIns: [] });
});

test('core files that differ are an alert', async () => {
  const res = await run({
    'core verify-checksums': {
      code: 1,
      stdout: '',
      stderr: [
        "Warning: File doesn't verify against checksum: wp-includes/version.php",
        'Warning: File should not exist: wp-content/uploads/shell.php',
        "Error: WordPress installation doesn't verify against checksums."
      ].join('\n')
    }
  });
  assert.ok(has(res, 'alert', 'core checksums differ'));
  assert.ok(has(res, 'alert', 'wp-includes/version.php'));
  assert.ok(has(res, 'alert', 'wp-content/uploads/shell.php'));
});

test('only benign core differences are informational', async () => {
  const res = await run({
    'core verify-checksums': {
      code: 1,
      stderr: [
        'Warning: File should not exist: wp-config-sample.php',
        'Warning: File should not exist: wp-content/error_log',
        "Error: WordPress installation doesn't verify against checksums."
      ].join('\n')
    }
  });
  assert.ok(has(res, 'info', 'only benign differences'));
  assert.equal(has(res, 'alert', 'core checksums'), false);
});

test('an unexpected core error line is an alert; silence is a warning', async () => {
  let res = await run({
    'core verify-checksums': {
      code: 1,
      stderr: 'Error: Could not download checksums'
    }
  });
  assert.ok(has(res, 'alert', 'Error: Could not download checksums'));

  res = await run({ 'core verify-checksums': { code: 7, stderr: 'weird' } });
  assert.ok(has(res, 'warn', 'core verify-checksums exited 7: weird'));
});

test('modified, added and missing plugin files', async () => {
  const rows = [
    { plugin_name: 'acme', file: 'a.php', message: 'Checksum does not match' },
    { plugin_name: 'acme', file: 'b.php', message: 'File was added' },
    { plugin_name: 'acme', file: 'c.php', message: 'File is missing' },
    { plugin_name: 'other', file: 'd.php', message: 'File is missing' }
  ];
  const res = await run({
    'plugin verify-checksums': {
      code: 1,
      stdout: `Notice: x\n${JSON.stringify(rows)}\n`,
      stderr: ''
    }
  });
  assert.ok(
    has(res, 'alert', 'plugin acme: 2 file(s) modified or added: a.php, b.php')
  );
  assert.ok(has(res, 'warn', 'plugin acme: 1 file(s) missing: c.php'));
  assert.ok(has(res, 'warn', 'plugin other: 1 file(s) missing: d.php'));
});

test('plugins that are not on wordpress.org are listed as unverifiable', async () => {
  const res = await run({
    'plugin verify-checksums': {
      code: 0,
      stdout: '',
      stderr: [
        'Warning: Could not retrieve the checksums for version 1.2.3 of plugin acme-pro, skipping.',
        'Warning: Could not retrieve the checksums for version 4.0 of plugin other, skipping.',
        'Warning: Could not retrieve the checksums for version 1.2.3 of plugin acme-pro, skipping.'
      ].join('\n')
    }
  });
  assert.ok(
    has(res, 'info', 'not verifiable (not on wordpress.org): acme-pro, other')
  );
  assert.equal(has(res, 'ok', 'plugin checksums verified'), false);
});

test('a plugin verification that fails silently is a warning', async () => {
  const res = await run({
    'plugin verify-checksums': {
      code: 2,
      stdout: 'garbage [oops',
      stderr: 'Boom'
    }
  });
  assert.ok(has(res, 'warn', 'plugin verify-checksums exited 2'));
});

test('a step that throws becomes a warning and the others still run', async () => {
  const conn = fakeConn(command =>
    command.includes('plugin verify-checksums')
      ? Promise.reject(new Error('channel closed'))
      : OK
  );
  const res = await integrity.run(makeCtx({ conn }));
  assert.ok(has(res, 'warn', 'pluginChecksums failed: channel closed'));
  assert.ok(has(res, 'ok', 'core checksums verified'));
});

test('mu-plugins off the allowlist: warn, or alert when new since the baseline', async () => {
  const answers = {
    'ls -1A wp-content/mu-plugins': ls(
      ['index.php', 'wpsip.php', 'extra.php'],
      []
    )
  };
  let res = await run(answers);
  assert.ok(has(res, 'warn', 'mu-plugin not on the allowlist: wpsip.php'));
  assert.ok(has(res, 'warn', 'extra.php (add it to allowedMuPlugins'));

  res = await run(answers, {
    baseline: { muPlugins: ['extra.php'], dropIns: [] }
  });
  assert.ok(has(res, 'alert', 'new mu-plugin not on the allowlist: wpsip.php'));
  assert.ok(has(res, 'warn', 'mu-plugin not on the allowlist: extra.php'));
});

test('new drop-ins since the baseline are an alert', async () => {
  const res = await run(
    {
      'ls -1A wp-content/mu-plugins': ls(
        [],
        ['db.php', 'advanced-cache.php', 'themes']
      )
    },
    { baseline: { muPlugins: [], dropIns: ['advanced-cache.php'] } }
  );
  assert.ok(has(res, 'alert', 'new wp-content drop-in(s): db.php'));
  assert.deepEqual(res.snapshot.dropIns, ['advanced-cache.php', 'db.php']);
});

test('suspicious directives report file:line and keyword, never the content', async () => {
  const res = await run({
    'grep -inE': {
      stdout: [
        '.htaccess:3:php_value auto_prepend_file /tmp/evil.php',
        'wp-config.php:20:eval($x);',
        '.user.ini:1:auto_prepend_file = wordfence-waf.php',
        'not a match line'
      ].join('\n')
    }
  });
  const msg = res.findings.find(f =>
    f.message.startsWith('suspicious')
  ).message;
  assert.match(msg, /\.htaccess:3 \(auto_prepend_file\)/);
  assert.ok(msg.includes('wp-config.php:20 (eval()'));
  assert.equal(msg.includes('wordfence'), false);
  assert.equal(msg.includes('/tmp/evil.php'), false);
});
