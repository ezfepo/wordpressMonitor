'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wpm-baseline-'));
process.env.WPM_STATE_DIR = dir;
const baseline = require('../../src/lib/security/baseline');

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
test.beforeEach(() => fs.rmSync(baseline.BASELINE_FILE, { force: true }));

test('loadBaseline: empty when the file is missing or malformed', () => {
  assert.deepEqual(baseline.loadBaseline(), { version: 1, sites: {} });
  fs.writeFileSync(baseline.BASELINE_FILE, '{"version":1}');
  assert.deepEqual(baseline.loadBaseline(), { version: 1, sites: {} });
  fs.writeFileSync(baseline.BASELINE_FILE, 'not json');
  assert.deepEqual(baseline.loadBaseline(), { version: 1, sites: {} });
});

test('setState / getState round trip', () => {
  const b = baseline.loadBaseline();
  assert.equal(baseline.getState(b, 'shop', 'admins'), null);
  baseline.setState(b, 'shop', 'admins', { appPasswords: 0 });
  assert.deepEqual(baseline.getState(b, 'shop', 'admins'), { appPasswords: 0 });
  assert.match(b.sites.shop.admins.updatedAt, /^\d{4}-\d{2}-\d{2}T/);
});

test('saveBaseline: writes atomically and loads back', () => {
  const b = baseline.loadBaseline();
  baseline.setState(b, 'shop', 'tls', { x: 1 });
  baseline.saveBaseline(b);
  assert.equal(fs.existsSync(`${baseline.BASELINE_FILE}.tmp`), false);
  const again = baseline.loadBaseline();
  assert.deepEqual(baseline.getState(again, 'shop', 'tls'), { x: 1 });
});
