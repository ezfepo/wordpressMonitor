'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  splitHeaders,
  collectParts,
  decodeHeader,
  parseMessage
} = require('../src/lib/mime');

const crlf = lines => Buffer.from(lines.join('\r\n'), 'latin1');

test('splitHeaders: lowercases names and unfolds continuation lines', () => {
  const { headers, body } = splitHeaders(
    crlf(['Subject: hello', ' world', 'From: a@b.c', '', 'body text'])
  );
  assert.equal(headers.subject, 'hello world');
  assert.equal(headers.from, 'a@b.c');
  assert.equal(body.toString(), 'body text');
});

test('splitHeaders: accepts bare LF separators', () => {
  const { headers, body } = splitHeaders(Buffer.from('A: 1\n\nrest'));
  assert.equal(headers.a, '1');
  assert.equal(body.toString(), 'rest');
});

test('splitHeaders: no blank line means no headers and an empty body', () => {
  const { headers, body } = splitHeaders(Buffer.from('just text'));
  assert.deepEqual(headers, {});
  assert.equal(body.length, 0);
});

test('collectParts: a plain message is one text/plain part', () => {
  const parts = collectParts(crlf(['Subject: x', '', 'hi']));
  assert.equal(parts.length, 1);
  assert.equal(parts[0].type, 'text/plain');
  assert.equal(parts[0].data.toString(), 'hi');
});

test('collectParts: multipart with base64 and quoted-printable parts', () => {
  const raw = crlf([
    'Content-Type: multipart/mixed; boundary="BB"',
    '',
    '--BB',
    'Content-Type: text/plain',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    'caf=E9 =3D ok=',
    ' soft',
    '--BB',
    'Content-Type: application/zip; name="report.zip"',
    'Content-Transfer-Encoding: base64',
    '',
    Buffer.from('PKdata').toString('base64'),
    '--BB--',
    ''
  ]);
  const parts = collectParts(raw);
  assert.equal(parts.length, 2);
  assert.equal(parts[0].data.toString('latin1').trimEnd(), 'café = ok soft');
  assert.equal(parts[1].type, 'application/zip');
  assert.equal(parts[1].filename, 'report.zip');
  assert.equal(parts[1].data.toString(), 'PKdata');
});

test('collectParts: nested multipart is flattened', () => {
  const raw = crlf([
    'Content-Type: multipart/mixed; boundary=outer',
    '',
    '--outer',
    'Content-Type: multipart/alternative; boundary=inner',
    '',
    '--inner',
    'Content-Type: text/plain',
    '',
    'plain',
    '--inner--',
    '--outer--',
    ''
  ]);
  const parts = collectParts(raw);
  assert.equal(parts.length, 1);
  assert.equal(parts[0].data.toString().trim(), 'plain');
});

test('decodeHeader: RFC 2047 Q and B words, adjacent words joined', () => {
  assert.equal(decodeHeader('=?utf-8?Q?caf=C3=A9_ok?='), 'café ok');
  assert.equal(
    decodeHeader('=?utf-8?B?SG9sYQ==?= =?utf-8?B?IG11bmRv?='),
    'Hola mundo'
  );
  assert.equal(decodeHeader('plain'), 'plain');
  assert.equal(decodeHeader(undefined), '');
});

test('decodeHeader: an unknown charset falls back to UTF-8', () => {
  assert.equal(decodeHeader('=?x-bogus?Q?abc?='), 'abc');
});

test('parseMessage: prefers text/plain', () => {
  const msg = parseMessage(
    crlf([
      'Subject: s',
      'Content-Type: multipart/alternative; boundary=b',
      '',
      '--b',
      'Content-Type: text/plain',
      '',
      'plain body',
      '--b',
      'Content-Type: text/html',
      '',
      '<p>html body</p>',
      '--b--',
      ''
    ])
  );
  assert.equal(msg.headers.subject, 's');
  assert.equal(msg.text, 'plain body');
});

test('parseMessage: falls back to tag-stripped HTML', () => {
  const msg = parseMessage(
    crlf([
      'Content-Type: text/html',
      '',
      '<style>p{}</style><p>Hello&nbsp;<b>world</b> &amp; co</p><div>next</div>'
    ])
  );
  assert.equal(msg.text, 'Hello world & co\nnext');
});

test('parseMessage: nested tags cannot rebuild a tag after stripping', () => {
  const msg = parseMessage(
    crlf([
      'Content-Type: text/html',
      '',
      '<scr<script>x</script>ipt>alert(1)</scr<script>x</script>ipt>ok<<b>b>i'
    ])
  );
  assert.ok(!/<\/?script/i.test(msg.text));
  assert.ok(msg.text.includes('ok'));
});

test('parseMessage: no readable body gives empty text', () => {
  assert.equal(
    parseMessage(crlf(['Content-Type: image/png', '', 'x'])).text,
    ''
  );
});
