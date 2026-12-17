'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const uploadsCron = require('../../src/lib/security/uploads-cron');
const { fakeConn, wpOut, makeCtx, has, severities } = require('../helpers');

const cronOut = (hooks = [], options = [], users = []) =>
  wpOut({ hooks, ioc: { options, users } });

// Routes by what each command looks for; unknown commands print nothing.
function server({
  uploads = '',
  cron = cronOut(),
  names = '',
  files = '',
  code = ''
}) {
  return fakeConn(command => {
    if (command.includes('_get_cron_array')) return cron;
    if (command.includes('find wp-content/uploads')) return { stdout: uploads };
    if (command.includes('ls -1A wp-content/mu-plugins'))
      return { stdout: names };
    if (command.includes('find wp-content \\(')) return { stdout: files };
    if (command.includes('grep -rIHoE')) return { stdout: code };
    return {};
  });
}

const run = (answers, over = {}) =>
  uploadsCron.run(makeCtx({ conn: server(answers), ...over }));

test('a clean site has no findings and records the cron hooks', async () => {
  const res = await run({ cron: cronOut(['wp_version_check', 'a_hook']) });
  assert.deepEqual(res.findings, []);
  assert.deepEqual(res.snapshot, { hooks: ['a_hook', 'wp_version_check'] });
});

test('PHP in uploads: unknown files alert, known ones are informational', async () => {
  const res = await run(
    {
      uploads: [
        'wp-content/uploads/2025/shell.php',
        'wp-content/uploads/mailchimp-for-wp/debug-log.php',
        'wp-content/uploads/vendor/known.php'
      ].join('\n')
    },
    { config: { ...makeCtx().config, allowedUploadsPhp: ['vendor/known.php'] } }
  );
  assert.ok(
    has(res, 'alert', 'PHP files in uploads: wp-content/uploads/2025/shell.php')
  );
  assert.ok(
    has(
      res,
      'info',
      'known PHP file(s) in uploads: wp-content/uploads/mailchimp-for-wp/debug-log.php, wp-content/uploads/vendor/known.php'
    )
  );
});

test('IOC cron hooks, options and user logins are alerts', async () => {
  const res = await run({
    cron: cronOut(['wpsip_task', 'normal'], ['wpsip_key'], ['sendinfo_admin'])
  });
  assert.ok(has(res, 'alert', 'IOC cron hook(s): wpsip_task'));
  assert.ok(has(res, 'alert', 'IOC option(s): wpsip_key'));
  assert.ok(has(res, 'alert', 'IOC user login(s): sendinfo_admin'));
});

test('new cron hooks since the baseline are a warning (IOC hooks are not repeated)', async () => {
  const res = await run(
    { cron: cronOut(['old', 'fresh', 'wpsip_x']) },
    { baseline: { hooks: ['old'] } }
  );
  assert.ok(has(res, 'warn', 'new cron hook(s): fresh'));
  assert.equal(has(res, 'warn', 'wpsip_x'), false);
  assert.ok(has(res, 'alert', 'IOC cron hook(s): wpsip_x'));
});

test('IOC in mu-plugin, plugin and file names', async () => {
  const res = await run({
    names: 'ok.php\nWPSip-helper.php\n@@\nsafe\nsendinfo-plugin\n',
    files: 'wp-content/plugins/x/wpsip.js\n'
  });
  assert.ok(
    has(
      res,
      'alert',
      'IOC mu-plugin/plugin: mu-plugins/WPSip-helper.php, plugins/sendinfo-plugin'
    )
  );
  assert.ok(
    has(res, 'alert', 'IOC file name(s): wp-content/plugins/x/wpsip.js')
  );
});

test('code scan: telegram and obfuscation alerts, allowlists, ignores and known false positives', async () => {
  const code = [
    'wp-content/plugins/bad/a.php:api.telegram.org',
    'wp-content/plugins/chat/b.php:api.telegram.org',
    'wp-content/themes/t/c.php:eval(base64_decode',
    'wp-content/plugins/wordfence/d.php:eval(base64_decode',
    'wp-content/plugins/wpforms-lite/src/Helpers/Chain.php:eval(gzinflate',
    'wp-content/mu-plugins/loose.php:api.telegram.org'
  ].join('\n');
  const res = await run(
    { code },
    { config: { ...makeCtx().config, allowedTelegramPlugins: ['chat'] } }
  );
  assert.ok(
    has(
      res,
      'alert',
      'api.telegram.org referenced in: wp-content/plugins/bad/a.php, wp-content/mu-plugins/loose.php'
    )
  );
  assert.ok(
    has(res, 'alert', 'obfuscated-code pattern in: wp-content/themes/t/c.php')
  );
  assert.ok(
    has(
      res,
      'info',
      'known false positive pattern in: wp-content/plugins/wpforms-lite/src/Helpers/Chain.php'
    )
  );
  assert.equal(
    res.findings.filter(f => f.message.includes('wordfence')).length,
    0
  );
  assert.deepEqual(severities(res).sort(), ['alert', 'alert', 'info']);
});
