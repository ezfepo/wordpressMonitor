'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { CONFIG_FILE, readConfig, updateConfig } = require('../src/lib/config');

// config.json holds credentials: never touch the real file from a test.
test('readConfig: parses the file', t => {
  t.mock.method(fs, 'readFileSync', () => '{"retentionDays":5}');
  assert.deepEqual(readConfig(), { retentionDays: 5 });
});

test('readConfig: a missing or broken file is an empty config', t => {
  t.mock.method(fs, 'readFileSync', () => {
    throw new Error('ENOENT');
  });
  assert.deepEqual(readConfig(), {});
  t.mock.method(fs, 'readFileSync', () => '{not json');
  assert.deepEqual(readConfig(), {});
});

test('updateConfig: shallow-merges the patch and keeps unrelated keys', t => {
  t.mock.method(fs, 'readFileSync', () => '{"a":1,"gmail":{"x":1}}');
  const write = t.mock.method(fs, 'writeFileSync', () => {});
  updateConfig({ gmail: { y: 2 }, b: 3 });
  assert.equal(write.mock.callCount(), 1);
  const [file, content] = write.mock.calls[0].arguments;
  assert.equal(file, CONFIG_FILE);
  assert.deepEqual(JSON.parse(content), { a: 1, gmail: { y: 2 }, b: 3 });
});
