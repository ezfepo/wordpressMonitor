'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const sucuri = require('../../src/lib/security/sucuri-audit');
const { fakeConn, makeCtx, has } = require('../helpers');

const line = (epoch, id, who, ip, text) =>
  `${epoch}_${id}:"Aviso: ${who}, ${ip}; ${text}"`;

// `queue` is served for the audit queue file, `logs` for the audit logs file.
function server({ queue, logs }) {
  return fakeConn(command => {
    const out = command.includes('auditqueue') ? queue : logs;
    return out ? { code: 0, stdout: out } : { code: 1 };
  });
}

const run = (files, over = {}) =>
  sucuri.run(makeCtx({ conn: server(files), ...over }));

test('no audit log on the site: unavailable', async () => {
  const res = await run({});
  assert.equal(res.unavailable, true);
  assert.equal(res.snapshot, null);
  assert.ok(has(res, 'info', 'Sucuri audit log not available'));
});

test('first run learns the login IPs and ignores local ones', async () => {
  const res = await run({
    queue: [
      line(1000, 1, 'ana', '203.0.113.5', 'User logged in'),
      line(1001, 2, 'cron', '127.0.0.1', 'User logged in'),
      line(1002, 3, 'ana', '203.0.113.5', 'User logged in'),
      'garbage line'
    ].join('\n')
  });
  assert.deepEqual(res.snapshot, {
    lastEpoch: 1002,
    knownIps: ['203.0.113.5']
  });
  assert.ok(has(res, 'info', 'learned 1 known login IP(s)'));
  assert.deepEqual(res.advance, { lastEpoch: 1002, knownIps: [] });
});

test('new events since the baseline are classified', async () => {
  const baseline = { lastEpoch: 1000, knownIps: ['203.0.113.5'] };
  const res = await run(
    {
      logs: [
        line(900, 0, 'old', '9.9.9.9', 'Plugin installed: ancient'),
        line(1100, 1, 'mal', '198.51.100.7', 'Plugin installed: evil'),
        line(1101, 2, 'mal', '198.51.100.7', 'User account was created; ID: 9'),
        line(1102, 3, 'mal', '198.51.100.7', 'Role changed to administrator'),
        line(1103, 4, 'mal', '198.51.100.7', 'Password changed'),
        line(
          1104,
          5,
          'mal',
          '198.51.100.7',
          'Media file added; ID: 1; name: x.zip; type:'
        ),
        line(1105, 6, 'mal', '198.51.100.7', 'Theme editor used'),
        line(1106, 7, 'mal', '198.51.100.7', 'User logged in'),
        line(1107, 8, 'ana', '203.0.113.5', 'User logged in'),
        line(
          1108,
          9,
          'mal',
          '198.51.100.7',
          'Media file added; ID: 2; name: photo.jpg; type:'
        ),
        line(
          1109,
          10,
          'wpcli',
          '127.0.0.1',
          'Plugin updated, plugin activated: seo'
        )
      ].join('\n')
    },
    { baseline }
  );
  assert.ok(has(res, 'alert', 'plugin change by mal (198.51.100.7)'));
  assert.ok(has(res, 'alert', 'user created by mal'));
  assert.ok(has(res, 'alert', 'role change by mal'));
  assert.ok(has(res, 'alert', 'password changed by mal'));
  assert.ok(has(res, 'alert', 'file added by mal (198.51.100.7): x.zip'));
  assert.ok(has(res, 'alert', 'theme change by mal'));
  assert.ok(has(res, 'alert', 'login from new IP 198.51.100.7: mal'));
  assert.ok(has(res, 'info', '1 plugin change(s) made by the server itself'));
  assert.ok(has(res, 'info', 'Sucuri audit: 10 new event(s) since'));
  assert.equal(
    res.findings.some(f => /photo\.jpg|203\.0\.113\.5/.test(f.message)),
    false
  );
  assert.equal(res.snapshot.lastEpoch, 1109);
  assert.deepEqual(res.advance, { lastEpoch: 1109, knownIps: ['203.0.113.5'] });
});

test('more than 15 alerts are summarized', async () => {
  const lines = [];
  for (let i = 0; i < 18; i++) {
    lines.push(
      line(2000 + i, i, 'mal', '198.51.100.7', `Plugin installed: p${i}`)
    );
  }
  const res = await run(
    { queue: lines.join('\n') },
    { baseline: { lastEpoch: 1000, knownIps: [] } }
  );
  assert.equal(res.findings.filter(f => f.severity === 'alert').length, 16);
  assert.ok(has(res, 'alert', '3 more Sucuri audit alert(s)'));
});

test('a baseline without lastEpoch reports events "since start"', async () => {
  const res = await run(
    { queue: line(5, 1, 'ana', '127.0.0.1', 'Something harmless') },
    { baseline: { knownIps: [] } }
  );
  assert.ok(has(res, 'info', 'since start'));
});
