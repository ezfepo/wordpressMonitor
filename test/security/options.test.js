'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const options = require('../../src/lib/security/options');
const { fakeConn, wpOut, makeCtx, has, severities } = require('../helpers');

const good = {
  siteurl: 'https://demo.test',
  home: 'https://www.demo.test',
  usersCanRegister: '0',
  defaultRole: 'subscriber',
  adminEmail: 'owner@demo.test',
  newAdminEmail: ''
};

const run = (o, over = {}) =>
  options.run(
    makeCtx({ conn: fakeConn(() => wpOut({ ...good, ...o })), ...over })
  );

test('healthy options: info only, admin email recorded', async () => {
  const res = await run({});
  assert.deepEqual(severities(res), ['info']);
  assert.deepEqual(res.snapshot, { adminEmail: 'owner@demo.test' });
});

test('siteurl/home pointing to another domain is an alert', async () => {
  const res = await run({
    siteurl: 'https://evil.test',
    home: 'https://evil.test'
  });
  assert.ok(
    has(
      res,
      'alert',
      'siteurl https://evil.test does not match the site domain demo.test'
    )
  );
  assert.ok(has(res, 'alert', 'home https://evil.test does not match'));
});

test('open registration and an administrator default role are alerts', async () => {
  const res = await run({
    usersCanRegister: '1',
    defaultRole: 'administrator'
  });
  assert.ok(has(res, 'alert', 'users_can_register is enabled'));
  assert.ok(has(res, 'alert', 'default_role is administrator'));
});

test('a missing users_can_register option counts as disabled', async () => {
  const res = await run({ usersCanRegister: '' });
  assert.equal(has(res, 'alert', 'users_can_register'), false);
});

test('a pending admin email change is a warning', async () => {
  const res = await run({ newAdminEmail: 'pending' });
  assert.ok(has(res, 'warn', 'admin email change is pending'));
});

test('admin_email changed since the baseline is an alert', async () => {
  const res = await run({}, { baseline: { adminEmail: 'old@demo.test' } });
  assert.ok(
    has(res, 'alert', 'admin_email changed: old@demo.test -> owner@demo.test')
  );
});

test('the domain falls back to the explicit siteUrl', async () => {
  const site = {
    name: 'x',
    sshHost: 'h',
    sshUser: 'u',
    wpPath: '/var/www',
    siteUrl: 'https://demo.test'
  };
  const res = await run({}, { site });
  assert.equal(has(res, 'alert', 'does not match'), false);
});
