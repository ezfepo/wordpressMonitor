'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const dmarc = require('../src/dmarc-fetch');

const highlights = (over = {}) => ({
  reports: 2,
  messages: 40,
  alignedPct: 97.5,
  rejectedOrQuarantined: 0,
  unknownSourceMessages: 0,
  attentionDomains: [],
  alertDomains: [],
  ...over
});
const out = (over = {}) => ({
  highlights: highlights(),
  domains: [],
  failed: [],
  ...over
});

test('loadLabel: config value or the "dmarc" default', t => {
  // Never read the real config.json.
  const read = t.mock.method(fs, 'readFileSync', () =>
    JSON.stringify({ gmail: { labels: { dmarc: 'reports' } } })
  );
  assert.equal(dmarc.loadLabel(), 'reports');
  read.mock.mockImplementation(() => '{}');
  assert.equal(dmarc.loadLabel(), 'dmarc');
  read.mock.mockImplementation(() => {
    throw new Error('ENOENT');
  });
  assert.equal(dmarc.loadLabel(), 'dmarc');
});

test('narrativeFor: nothing parsed', () => {
  const lines = dmarc.narrativeFor(
    out({ highlights: highlights({ reports: 0 }) })
  );
  assert.deepEqual(lines, ['No DMARC reports could be parsed.']);
});

test('narrativeFor: all aligned, weak policy suggests tightening', () => {
  const lines = dmarc.narrativeFor(
    out({
      domains: [
        { domain: 'a.test', policy: { p: 'none' }, sources: [] },
        { domain: 'b.test', policy: {}, sources: [] },
        { domain: 'c.test', policy: { p: 'reject' }, sources: [] }
      ]
    })
  );
  assert.match(
    lines[0],
    /2 report\(s\) covering 40 message\(s\); 97.5% aligned/
  );
  assert.match(lines[1], /safe to tighten.*a\.test, b\.test/);
  assert.doesNotMatch(lines[1], /c\.test/);
});

test('narrativeFor: all aligned and already enforcing', () => {
  const lines = dmarc.narrativeFor(
    out({
      domains: [{ domain: 'a.test', policy: { p: 'reject' }, sources: [] }]
    })
  );
  assert.match(lines[1], /policies are already enforcing/);
});

test('narrativeFor: unknown sources list IPs with reverse DNS', () => {
  const lines = dmarc.narrativeFor(
    out({
      highlights: highlights({
        alertDomains: ['a.test'],
        unknownSourceMessages: 5
      }),
      domains: [
        {
          domain: 'a.test',
          status: 'alert',
          policy: { p: 'none' },
          sources: [
            { class: 'unknown', ip: '1.2.3.4', ptr: 'mail.evil.test' },
            { class: 'unknown', ip: '5.6.7.8', ptr: null },
            { class: 'ok', ip: '9.9.9.9' }
          ]
        }
      ]
    })
  );
  const text = lines.join('\n');
  assert.match(text, /Unknown sources are sending as your domain \(5 message/);
  assert.match(text, /a\.test: 1\.2\.3\.4 \(mail\.evil\.test\), 5\.6\.7\.8\./);
  assert.doesNotMatch(text, /9\.9\.9\.9/);
  assert.match(text, /Not yet safe to tighten/);
});

test('narrativeFor: known senders failing alignment, rejections, failures', () => {
  const lines = dmarc.narrativeFor(
    out({
      highlights: highlights({
        attentionDomains: ['a.test'],
        rejectedOrQuarantined: 3
      }),
      domains: [
        {
          domain: 'a.test',
          status: 'attention',
          policy: { p: 'none' },
          sources: [{ class: 'known-unaligned', sender: 'Mailchimp' }]
        }
      ],
      failed: [{ messageId: 'm1' }, { messageId: 'm2' }]
    })
  );
  const text = lines.join('\n');
  assert.match(text, /fix SPF\/DKIM for them: a\.test: Mailchimp/);
  assert.match(text, /3 message\(s\) were quarantined or rejected/);
  assert.match(text, /Not yet safe to tighten/);
  assert.match(text, /2 message\(s\) could not be parsed/);
});
