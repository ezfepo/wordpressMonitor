'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { compareVersions, satisfiesOperator } = require('../src/lib/version');

test('compareVersions: numeric, not lexical', () => {
  assert.equal(compareVersions('1.10', '1.9'), 1);
  assert.equal(compareVersions('1.2.3', '1.2.4'), -1);
  assert.equal(compareVersions('6.5', '6.5'), 0);
});

test('compareVersions: missing segments count as 0', () => {
  assert.equal(compareVersions('6.5', '6.5.0'), 0);
  assert.equal(compareVersions('6.5.1', '6.5'), 1);
  assert.equal(compareVersions(8, '8.0.0'), 0);
});

test('satisfiesOperator: every WPVulnerability operator', () => {
  assert.equal(satisfiesOperator('1.0', 'lt', '1.1'), true);
  assert.equal(satisfiesOperator('1.1', 'lt', '1.1'), false);
  assert.equal(satisfiesOperator('1.1', 'le', '1.1'), true);
  assert.equal(satisfiesOperator('1.1', 'eq', '1.1.0'), true);
  assert.equal(satisfiesOperator('1.2', 'ne', '1.1'), true);
  assert.equal(satisfiesOperator('1.2', 'gt', '1.1'), true);
  assert.equal(satisfiesOperator('1.1', 'ge', '1.1'), true);
  assert.equal(satisfiesOperator('1.0', 'ge', '1.1'), false);
});

test('satisfiesOperator: an unknown operator never matches', () => {
  assert.equal(satisfiesOperator('1.0', '>=', '0.1'), false);
});
