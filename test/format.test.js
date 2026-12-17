'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

// Must be set before the module reads the machine's time zone.
process.env.TZ = 'America/Argentina/Buenos_Aires';
const {
  REPORT_TIME_ZONE,
  formatTimestamp,
  timestampSlug
} = require('../src/lib/format');

test('REPORT_TIME_ZONE follows the TZ environment variable', () => {
  assert.match(REPORT_TIME_ZONE, /Buenos_Aires/);
});

test('formatTimestamp: YYYY-MM-DD HH:mm:ss with the zone name', () => {
  assert.equal(
    formatTimestamp(new Date('2026-12-17T15:04:05Z')),
    '2026-12-17 12:04:05 GMT-3'
  );
});

test('formatTimestamp: midnight is 00, never 24', () => {
  assert.match(
    formatTimestamp(new Date('2026-12-17T03:00:00Z')),
    /^2026-12-17 00:00:00 /
  );
});

test('timestampSlug: file-name safe', () => {
  assert.equal(
    timestampSlug(new Date('2026-12-17T15:04:05Z')),
    '2026-12-17-120405'
  );
});
