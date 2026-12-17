'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const ah = require('../src/apply-headers');

test('buildPolicy: strict defaults, no frame-src without extras', () => {
  const policy = ah.buildPolicy({});
  assert.match(
    policy,
    /^default-src 'self'; script-src 'self' 'unsafe-inline' https:;/
  );
  for (const d of [
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'self'",
    'upgrade-insecure-requests'
  ]) {
    assert.ok(policy.includes(d), d);
  }
  assert.doesNotMatch(policy, /frame-src/);
  assert.doesNotMatch(policy, /unsafe-eval/);
});

test('buildPolicy: per-site frame and script extras', () => {
  const policy = ah.buildPolicy({
    cspFrameSrc: ['https://www.youtube.com', 'https://js.stripe.com'],
    cspScriptSrcExtra: ["'unsafe-eval'"]
  });
  assert.match(
    policy,
    /script-src 'self' 'unsafe-inline' 'unsafe-eval' https:/
  );
  assert.match(
    policy,
    /frame-src 'self' https:\/\/www\.youtube\.com https:\/\/js\.stripe\.com/
  );
  assert.ok(!ah.buildPolicy({ cspFrameSrc: [] }).includes('frame-src'));
});

test('buildBlock: markers, headers, and CSP removed for admin paths', () => {
  const lines = ah.buildBlock({}).split('\n');
  assert.equal(lines[0], '# BEGIN wordpressMonitor security headers');
  assert.equal(lines.at(-2), '# END wordpressMonitor security headers');
  assert.equal(lines.at(-1), '', 'ends with a newline');
  const text = lines.join('\n');
  for (const h of [
    'Strict-Transport-Security',
    'X-Content-Type-Options "nosniff"',
    'X-Frame-Options "SAMEORIGIN"',
    'Referrer-Policy',
    'Permissions-Policy',
    'Content-Security-Policy'
  ]) {
    assert.ok(text.includes(h), h);
  }
  const ifAt = text.indexOf('<If ');
  assert.ok(ifAt > text.indexOf('set Content-Security-Policy'));
  assert.match(text, /wp-admin\/\|wp-login/);
  assert.match(
    text,
    /<If[^\n]*\n\s*Header always unset Content-Security-Policy\n\s*<\/If>/
  );
});

test('buildBlock: embeds the site policy', () => {
  const site = { cspFrameSrc: ['https://x.test'] };
  assert.ok(ah.buildBlock(site).includes(ah.buildPolicy(site)));
});

test('parseArgs: flags, and unknown arguments are rejected', () => {
  assert.deepEqual(ah.parseArgs([]), { site: null, dryRun: false });
  assert.deepEqual(ah.parseArgs(['--dry-run', '--site', 'a']), {
    site: 'a',
    dryRun: true
  });
  assert.throws(() => ah.parseArgs(['--dryrun']), /Unknown argument/);
});
