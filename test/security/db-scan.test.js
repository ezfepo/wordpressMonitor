'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const dbScan = require('../../src/lib/security/db-scan');
const { fakeConn, wpOut, makeCtx, has } = require('../helpers');

const hit = (id, label, patterns, sig) => ({ id, label, patterns, sig });
const scan = (over = {}) => ({
  posts: [],
  postmeta: [],
  options: [],
  truncated: [],
  ...over
});

const run = (result, over = {}) =>
  dbScan.run(makeCtx({ conn: fakeConn(() => wpOut(result)), ...over }));

test('nothing found: no findings, empty snapshot', async () => {
  const res = await run(scan());
  assert.deepEqual(res.findings, []);
  assert.deepEqual(res.snapshot, { hits: {} });
});

test('first run: hits are informational and become the baseline', async () => {
  const res = await run(
    scan({
      posts: [hit(12, 'page', ['<script', 'eval('], 'aaa')],
      postmeta: [hit(5, '_x', ['<iframe'], 'bbb')],
      options: [hit('widget_text', 'widget_text', ['hidden-link'], 'ccc')]
    })
  );
  assert.ok(has(res, 'info', '1 post hit(s): ID 12 (page): <script+eval('));
  assert.ok(has(res, 'info', '1 postmeta hit(s): ID 5 [_x]: <iframe'));
  assert.ok(has(res, 'info', '1 option hit(s): widget_text: hidden-link'));
  assert.deepEqual(res.snapshot.hits, {
    'posts:12': 'aaa',
    'postmeta:5': 'bbb',
    'options:widget_text': 'ccc'
  });
});

test('with a baseline: unchanged hits are muted, new or edited ones warn', async () => {
  const res = await run(
    scan({
      posts: [
        hit(1, 'post', ['<script'], 'same'),
        hit(2, 'post', ['<script'], 'edited'),
        hit(3, 'post', ['eval('], 'new')
      ],
      truncated: ['posts']
    }),
    { baseline: { hits: { 'posts:1': 'same', 'posts:2': 'before' } } }
  );
  assert.ok(
    has(
      res,
      'warn',
      '2 post hit(s) new or changed (truncated): ID 2 (post): <script, ID 3 (post): eval('
    )
  );
  assert.ok(
    has(
      res,
      'info',
      '1 known post hit(s) unchanged (truncated): ID 1 (post): <script'
    )
  );
});

test('the site own domain and the configured ones are passed as allowed hosts', async () => {
  const conn = fakeConn(() => wpOut(scan()));
  await dbScan.run(
    makeCtx({
      conn,
      config: { ...makeCtx().config, dbScanAllowedDomains: ['cdn.example'] }
    })
  );
  const cmd = conn.commands[0];
  const params = JSON.parse(
    Buffer.from(
      cmd.match(/base64_decode\('\\''([A-Za-z0-9+/=]+)/)[1],
      'base64'
    ).toString()
  );
  assert.deepEqual(params.allowedDomains, ['demo.test', 'cdn.example']);
  assert.equal(params.max, 25);
});
