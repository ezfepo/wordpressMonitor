'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const admins = require('../../src/lib/security/admins');
const { fakeConn, wpOut, makeCtx, has, severities } = require('../helpers');

const user = (id, login, over = {}) => ({
  id,
  login,
  email: `${login}@example.test`,
  registered: '2025-01-01 00:00:00',
  roles: ['administrator'],
  adminRole: true,
  passSig: `sig-${id}`,
  appPasswords: 0,
  ...over
});

const ctxWith = (users, over = {}) =>
  makeCtx({ conn: fakeConn(() => wpOut(users)), ...over });

test('one expected administrator: info only, snapshot recorded', async () => {
  const res = await admins.run(ctxWith([user(1, 'owner')]));
  assert.deepEqual(severities(res), ['info']);
  assert.ok(has(res, 'info', 'admin ID 1 owner <owner@example.test>'));
  assert.equal(res.snapshot.appPasswords, 0);
  assert.equal(res.snapshot.admins[1].login, 'owner');
});

test('more administrators than expected is an alert', async () => {
  const res = await admins.run(ctxWith([user(1, 'a'), user(2, 'b')]));
  assert.ok(has(res, 'alert', '2 administrators (expected 1)'));
});

test('a user with admin capabilities but not the role is an alert', async () => {
  const sneaky = user(7, 'sneaky', { adminRole: false, roles: ['editor'] });
  const res = await admins.run(ctxWith([user(1, 'owner'), sneaky]));
  assert.ok(
    has(res, 'alert', 'user sneaky (ID 7, role editor) has administrator')
  );
});

test('capability users already in the baseline are not repeated', async () => {
  const known = user(7, 'svc', { adminRole: false, roles: [] });
  const res = await admins.run(
    ctxWith([user(1, 'owner'), known], {
      baseline: { admins: { 1: user(1, 'owner'), 7: known }, appPasswords: 0 }
    })
  );
  assert.equal(
    res.findings.some(f => f.message.includes('administrator capabilities')),
    false
  );
});

test('application passwords above the baseline are an alert', async () => {
  const res = await admins.run(
    ctxWith([user(1, 'owner', { appPasswords: 2 })], {
      baseline: { admins: {}, appPasswords: 1 }
    })
  );
  assert.ok(has(res, 'alert', 'unexpected application password(s): owner (2)'));
});

test('baseline diff: removed, modified and new administrators', async () => {
  const baselineAdmins = {
    1: {
      login: 'owner',
      email: 'owner@example.test',
      roles: ['administrator'],
      passSig: 'old'
    },
    2: {
      login: 'gone',
      email: 'g@example.test',
      roles: ['administrator'],
      passSig: 'x'
    }
  };
  const res = await admins.run(
    ctxWith([user(1, 'owner'), user(3, 'fresh')], {
      baseline: { admins: baselineAdmins, appPasswords: 0 },
      config: { ...makeCtx().config, expectedAdmins: 2 }
    })
  );
  assert.ok(has(res, 'alert', 'administrator removed: gone (ID 2)'));
  assert.ok(
    has(res, 'alert', 'administrator modified: owner (ID 1): password')
  );
  assert.ok(has(res, 'alert', 'new administrator: fresh (ID 3'));
});

test('an unchanged baseline stays quiet', async () => {
  const owner = user(1, 'owner');
  const res = await admins.run(
    ctxWith([owner], {
      baseline: { admins: { 1: owner }, appPasswords: 0 }
    })
  );
  assert.deepEqual(severities(res), ['info']);
});
