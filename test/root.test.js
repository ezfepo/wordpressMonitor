'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { ROOT } = require('../src/lib/root');

test('ROOT is the closest folder upwards that has package.json', () => {
  assert.ok(fs.existsSync(path.join(ROOT, 'package.json')));
  assert.equal(ROOT, path.resolve(__dirname, '..'));
});
