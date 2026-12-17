'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { CHECKS, CHECK_IDS } = require('../../src/lib/security');

test('every check exports the documented shape', () => {
  assert.equal(CHECKS.length, 11);
  for (const check of CHECKS) {
    assert.equal(typeof check.id, 'string');
    assert.equal(typeof check.title, 'string');
    assert.equal(typeof check.needsSsh, 'boolean');
    assert.equal(typeof check.run, 'function');
  }
});

test('check ids are unique and keep the documented order', () => {
  assert.deepEqual(CHECK_IDS, [
    'admins',
    'options',
    'integrity',
    'uploads-cron',
    'sucuri-audit',
    'db-scan',
    'public-site',
    'exposed-files',
    'backups',
    'tls',
    'abandoned'
  ]);
});
