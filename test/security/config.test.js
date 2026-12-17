'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {
  DEFAULTS,
  securityConfig,
  globalSecurityConfig
} = require('../../src/lib/security/config');

const withConfig = (t, config) =>
  t.mock.method(fs, 'readFileSync', () => JSON.stringify(config));

test('defaults apply when config.json has no security section', t => {
  withConfig(t, {});
  assert.deepEqual(securityConfig({}), DEFAULTS);
  assert.deepEqual(globalSecurityConfig(), DEFAULTS);
});

test('arrays are merged as a union, scalars are replaced', t => {
  withConfig(t, {
    security: { allowedMuPlugins: ['custom.php', 'index.php'], tlsWarnDays: 30 }
  });
  const cfg = securityConfig({});
  assert.deepEqual(cfg.allowedMuPlugins, [
    ...DEFAULTS.allowedMuPlugins,
    'custom.php'
  ]);
  assert.equal(cfg.tlsWarnDays, 30);
});

test('per-site fields override the global section', t => {
  withConfig(t, { security: { expectedAdmins: 2, iocPatterns: ['evil'] } });
  const cfg = securityConfig({
    expectedAdmins: 3,
    iocPatterns: ['bad'],
    expectXmlrpc: true,
    unrelated: 'ignored'
  });
  assert.equal(cfg.expectedAdmins, 3);
  assert.equal(cfg.expectXmlrpc, true);
  assert.deepEqual(cfg.iocPatterns, ['wpsip', 'sendinfo', 'evil', 'bad']);
  assert.equal('unrelated' in cfg, false);
});

test('null and undefined values never erase a default', t => {
  withConfig(t, { security: { tlsWarnDays: null, abandonedYears: undefined } });
  assert.equal(securityConfig({ tlsAlertDays: null }).tlsWarnDays, 14);
  assert.equal(globalSecurityConfig().abandonedYears, 2);
  assert.equal(securityConfig(null).tlsAlertDays, 7);
});

test('a non-array value for an array key replaces the default', t => {
  withConfig(t, { security: { spamKeywords: 'casino' } });
  assert.equal(globalSecurityConfig().spamKeywords, 'casino');
});
