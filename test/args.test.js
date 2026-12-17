'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseDryRun } = require('../src/lib/args');

test('parseDryRun: no arguments is a real run', () => {
  assert.equal(parseDryRun([]), false);
});

test('parseDryRun: --dry-run is a dry run', () => {
  assert.equal(parseDryRun(['--dry-run']), true);
});

test('parseDryRun: a mistyped flag throws instead of running for real', () => {
  assert.throws(() => parseDryRun(['--dryrun']), /Unknown argument: --dryrun/);
  assert.throws(
    () => parseDryRun(['--dry-run', '--site', 'x']),
    /Unknown argument: --site x/
  );
});
