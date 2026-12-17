'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const backups = require('../../src/lib/security/backups');
const { makeCtx, has } = require('../helpers');

test('backups are reported unavailable, with the reason', async t => {
  t.mock.method(fs, 'readFileSync', () => '{}');
  let res = await backups.run(makeCtx());
  assert.equal(res.unavailable, true);
  assert.equal(res.snapshot, null);
  assert.ok(has(res, 'info', 'no hostinger.apiToken in config.json'));

  t.mock.method(fs, 'readFileSync', () => '{"hostinger":{"apiToken":"t"}}');
  res = await backups.run(makeCtx());
  assert.ok(has(res, 'info', 'no backup endpoint for shared web hosting'));
});
