'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// The registry honors WPM_STATE_DIR (tests only): use a throwaway folder.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wpm-unmatched-'));
process.env.WPM_STATE_DIR = dir;
const unmatched = require('../src/lib/unmatched');

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
test.beforeEach(() => fs.rmSync(unmatched.FILE, { force: true }));

const mail = (over = {}) => ({
  threadId: 't1',
  date: '2026-12-01T10:00:00Z',
  from: 'WordPress <wp@example.com>',
  subject: 'Login blocked from 1.2.3.4 on shop.example.com (3 tries)',
  category: 'other',
  ...over
});

test('patternOf: masks IPs, domains and numbers; keeps the sender address', () => {
  assert.equal(
    unmatched.patternOf(mail()),
    'wp@example.com | Login blocked from <ip> on <domain> (<n> tries)'
  );
  assert.equal(
    unmatched.patternOf({ from: 'a@b.c', subject: 'x   y 42' }),
    'a@b.c | x y <n>'
  );
  assert.equal(
    unmatched.patternOf({ from: 'a@b.c', subject: 'from 2001:db8::1' }),
    'a@b.c | from <ip>'
  );
});

test('isUnmatched: category or kind "other"', () => {
  assert.equal(unmatched.isUnmatched({ category: 'other' }), true);
  assert.equal(unmatched.isUnmatched({ kind: 'other' }), true);
  assert.equal(unmatched.isUnmatched({ category: 'updates' }), false);
});

test('entryId: stable for the same mail, different otherwise', () => {
  assert.equal(unmatched.entryId(mail()), unmatched.entryId(mail()));
  assert.notEqual(
    unmatched.entryId(mail()),
    unmatched.entryId(mail({ subject: 'other' }))
  );
  assert.equal(unmatched.entryId(mail()).length, 16);
});

test('load: empty registry when the file is missing or invalid', () => {
  assert.deepEqual(unmatched.load(), { version: 1, entries: [] });
  fs.writeFileSync(unmatched.FILE, '{"entries":"nope"}');
  assert.deepEqual(unmatched.load(), { version: 1, entries: [] });
});

test('record: adds only unmatched mails, is idempotent and persists', () => {
  const mails = [mail(), mail({ category: 'updates', threadId: 't2' })];
  assert.equal(unmatched.record(mails, 'run-1'), 1);
  assert.equal(unmatched.record(mails, 'run-2'), 0);
  const saved = JSON.parse(fs.readFileSync(unmatched.FILE, 'utf8'));
  assert.equal(saved.entries.length, 1);
  assert.equal(saved.entries[0].run, 'run-1');
  assert.equal(saved.entries[0].site, null);
});

test('record: persist=false leaves the file alone', () => {
  const registry = { version: 1, entries: [] };
  assert.equal(unmatched.record([mail()], 'r', registry, false), 1);
  assert.equal(registry.entries.length, 1);
  assert.equal(fs.existsSync(unmatched.FILE), false);
});

test('summarize: one row per pattern, most frequent first', () => {
  const registry = { version: 1, entries: [] };
  unmatched.record(
    [
      mail({ threadId: 'a', date: '2026-12-01', site: 'one' }),
      mail({ threadId: 'b', date: '2026-12-03', site: 'two' }),
      mail({
        threadId: 'c',
        date: '2026-12-02',
        subject: 'Something else',
        from: 'x@y.z'
      })
    ],
    'run-1',
    registry,
    false
  );
  const rows = unmatched.summarize(registry);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].count, 2);
  assert.deepEqual(rows[0].sites, ['one', 'two']);
  assert.equal(rows[0].firstSeen, '2026-12-01');
  assert.equal(rows[0].lastSeen, '2026-12-03');
  assert.equal(rows[0].runs, 1);
  assert.equal(rows[1].count, 1);
  assert.deepEqual(rows[1].sites, ['-']);
});
