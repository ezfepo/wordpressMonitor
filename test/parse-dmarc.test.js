'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const dns = require('node:dns');
const dmarc = require('../src/parse-dmarc');
const { CONFIG_FILE } = require('../src/lib/config');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wpm-dmarc-'));
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

const record = (
  ip,
  count,
  { disposition = 'none', dkim = 'pass', spf = 'pass' } = {}
) => `
  <record>
    <row><source_ip>${ip}</source_ip><count>${count}</count>
      <policy_evaluated><disposition>${disposition}</disposition><dkim>${dkim}</dkim><spf>${spf}</spf></policy_evaluated>
    </row>
    <identifiers><header_from>demo.test</header_from></identifiers>
    <auth_results>
      <dkim><domain>demo.test</domain><selector>s1</selector><result>${dkim}</result></dkim>
      <spf><domain>demo.test</domain><result>${spf}</result></spf>
    </auth_results>
  </record>`;

const xml = (records, domain = 'demo.test') => `<?xml version="1.0"?>
<feedback>
  <report_metadata><org_name>google.com</org_name><report_id>r-1</report_id>
    <date_range><begin>1764547200</begin><end>1764633600</end></date_range></report_metadata>
  <policy_published><domain>${domain}</domain><p>none</p><sp>none</sp><pct>100</pct><adkim>r</adkim><aspf>r</aspf></policy_published>
  ${records.join('\n')}
</feedback>`;

// A single-entry ZIP (the format DMARC senders use), built by hand.
function zip(content, { deflate = true, name = 'r.xml' } = {}) {
  const data = Buffer.from(content);
  const body = deflate ? zlib.deflateRawSync(data) : data;
  const header = Buffer.alloc(30);
  header.writeUInt32LE(0x04034b50, 0);
  header.writeUInt16LE(deflate ? 8 : 0, 8);
  header.writeUInt32LE(zlib.crc32(data), 14);
  header.writeUInt32LE(body.length, 18);
  header.writeUInt32LE(data.length, 22);
  header.writeUInt16LE(name.length, 26);
  return Buffer.concat([header, Buffer.from(name), body]);
}

const write = (name, content) => {
  const file = path.join(dir, name);
  fs.writeFileSync(file, content);
  return file;
};

test('parseArgs: files, --out and --label', () => {
  assert.deepEqual(
    dmarc.parseArgs(['a.xml', '--out', 'o.json', 'b.gz', '--label', 'weekly']),
    {
      files: ['a.xml', 'b.gz'],
      out: 'o.json',
      label: 'weekly'
    }
  );
  assert.deepEqual(dmarc.parseArgs([]), {
    files: [],
    out: null,
    label: 'dmarc'
  });
});

test('parseReportXml: metadata, policy and records', () => {
  const report = dmarc.parseReportXml(
    xml([
      record('203.0.113.1', 5),
      record('198.51.100.2', 2, {
        disposition: 'reject',
        dkim: 'fail',
        spf: 'fail'
      })
    ])
  );
  assert.equal(report.org, 'google.com');
  assert.equal(report.reportId, 'r-1');
  assert.equal(report.domain, 'demo.test');
  assert.deepEqual(report.policy, {
    p: 'none',
    sp: 'none',
    pct: '100',
    adkim: 'r',
    aspf: 'r'
  });
  assert.equal(report.dateBegin, '2025-12-01T00:00:00.000Z');
  assert.equal(report.records.length, 2);
  assert.deepEqual(report.records[0], {
    ip: '203.0.113.1',
    count: 5,
    disposition: 'none',
    dkimEval: 'pass',
    spfEval: 'pass',
    headerFrom: 'demo.test',
    dkim: [{ domain: 'demo.test', selector: 's1', result: 'pass' }],
    spf: [{ domain: 'demo.test', result: 'pass' }]
  });
  assert.equal(report.records[1].disposition, 'reject');
});

test('parseReportXml: tolerates an empty document', () => {
  const report = dmarc.parseReportXml('<feedback/>');
  assert.equal(report.domain, null);
  assert.equal(report.dateBegin, null);
  assert.deepEqual(report.records, []);
});

test('extractXml / unzipFirst: plain, gzip, ZIP (deflated and stored) and CRC warnings', () => {
  const doc = xml([record('203.0.113.1', 1)]);
  const warnings = [];
  assert.equal(dmarc.extractXml({ data: Buffer.from(doc) }, warnings), doc);
  assert.equal(dmarc.extractXml({ data: zlib.gzipSync(doc) }, warnings), doc);
  assert.equal(dmarc.extractXml({ data: zip(doc) }, warnings), doc);
  assert.equal(
    dmarc.extractXml({ data: zip(doc, { deflate: false }) }, warnings),
    doc
  );
  assert.deepEqual(warnings, []);

  const corrupt = zip(doc, { deflate: false });
  corrupt.writeUInt32LE(0x12345678, 14);
  dmarc.extractXml({ data: corrupt }, warnings);
  assert.deepEqual(warnings, ['ZIP CRC mismatch (content read anyway)']);

  assert.throws(
    () => dmarc.unzipFirst(Buffer.alloc(40), []),
    /not a ZIP local file header/
  );
});

test('loadReportFromFile: xml, gz, eml and b64 files', () => {
  const doc = xml([record('203.0.113.1', 3)]);
  assert.equal(
    dmarc.loadReportFromFile(write('plain.xml', doc)).records[0].count,
    3
  );
  assert.equal(
    dmarc.loadReportFromFile(write('r.xml.gz', zlib.gzipSync(doc))).messageId,
    'r.xml'
  );

  const eml = [
    'Subject: Report Domain: demo.test',
    'Content-Type: multipart/mixed; boundary=BB',
    '',
    '--BB',
    'Content-Type: text/plain',
    '',
    'see attachment',
    '--BB',
    'Content-Type: application/gzip; name="report.xml.gz"',
    'Content-Transfer-Encoding: base64',
    '',
    zlib.gzipSync(doc).toString('base64'),
    '--BB--',
    ''
  ].join('\r\n');
  assert.equal(
    dmarc.loadReportFromFile(write('mail1.eml', eml)).domain,
    'demo.test'
  );
  const b64 = write('mail2.b64', Buffer.from(eml).toString('base64url'));
  assert.equal(dmarc.loadReportFromFile(b64).messageId, 'mail2');

  const noAttachment = [
    'Subject: x',
    'Content-Type: text/plain',
    '',
    'hi'
  ].join('\r\n');
  assert.throws(
    () => dmarc.loadReportFromFile(write('none.eml', noAttachment)),
    /no DMARC attachment found/
  );
  assert.throws(
    () =>
      dmarc.loadReportFromFile(
        write('none.b64', Buffer.from(noAttachment).toString('base64url'))
      ),
    /no DMARC attachment found/
  );
  assert.throws(
    () => dmarc.loadReportFromFile(write('bad.xml', '<feedback></feedback>')),
    /not a recognizable DMARC aggregate report/
  );
});

test('classify: known sources by IP or PTR, aligned or not', () => {
  const sources = [
    { name: 'Google', match: ['^209\\.85\\.', 'google\\.com$'] }
  ];
  assert.deepEqual(dmarc.classify(sources, '209.85.1.1', null, true), {
    sender: 'Google',
    class: 'ok'
  });
  assert.deepEqual(
    dmarc.classify(sources, '10.0.0.1', 'mail.GOOGLE.com', false),
    { sender: 'Google', class: 'known-unaligned' }
  );
  assert.deepEqual(dmarc.classify(sources, '10.0.0.1', null, true), {
    sender: null,
    class: 'unknown'
  });
  assert.deepEqual(dmarc.classify([], '10.0.0.1', 'x', true), {
    sender: null,
    class: 'unknown'
  });
});

// buildOutput reads config.json (known sources) and does reverse DNS: mock both.
function mockEnvironment(t, { sources = [], ptr = {} } = {}) {
  const real = fs.readFileSync;
  t.mock.method(fs, 'readFileSync', (file, ...rest) =>
    file === CONFIG_FILE
      ? JSON.stringify({ dmarc: { knownSources: sources } })
      : real(file, ...rest)
  );
  t.mock.method(dns.promises, 'reverse', async ip => {
    if (!ptr[ip]) throw new Error('ENOTFOUND');
    return [ptr[ip]];
  });
}

test('buildOutput: aligned totals, source classes and domain status', async t => {
  mockEnvironment(t, {
    sources: [{ name: 'Mail host', match: ['^203\\.0\\.113\\.'] }],
    ptr: { '203.0.113.1': 'mx.host.test' }
  });
  const good = write(
    'good.xml',
    xml([
      record('203.0.113.1', 8),
      record('203.0.113.1', 2, {
        dkim: 'fail',
        spf: 'fail',
        disposition: 'quarantine'
      })
    ])
  );
  const spoof = write(
    'spoof.xml',
    xml(
      [
        record('198.51.100.9', 4, {
          dkim: 'fail',
          spf: 'fail',
          disposition: 'reject'
        })
      ],
      'other.test'
    )
  );
  const broken = write('broken.xml', 'not xml');
  const out = await dmarc.buildOutput([good, spoof, broken], 'weekly');

  assert.equal(out.label, 'weekly');
  assert.equal(out.highlights.reports, 2);
  assert.equal(out.highlights.messages, 14);
  assert.equal(out.highlights.alignedPct, 57.1);
  assert.equal(out.highlights.rejectedOrQuarantined, 6);
  assert.equal(out.highlights.unknownSourceMessages, 4);
  assert.deepEqual(
    out.highlights.topSources.map(s => [s.ip, s.count, s.ptr]),
    [
      ['203.0.113.1', 10, 'mx.host.test'],
      ['198.51.100.9', 4, null]
    ]
  );
  assert.deepEqual(out.highlights.alertDomains, ['other.test']);
  assert.deepEqual(out.highlights.attentionDomains, ['demo.test']);
  assert.equal(out.highlights.dateBegin, '2025-12-01T00:00:00.000Z');
  assert.equal(out.failed.length, 1);
  assert.equal(out.failed[0].messageId, 'broken');
  const demo = out.domains.find(d => d.domain === 'demo.test');
  // A known source with some unaligned mail is not "ok" overall.
  assert.equal(demo.status, 'attention');
  assert.equal(demo.sources[0].count, 10);
  assert.equal(demo.sources[0].aligned, 8);
  assert.deepEqual(demo.sources[0].disposition, { none: 8, quarantine: 2 });
});

test('buildOutput: a known but unaligned sender needs attention; no reports is empty', async t => {
  mockEnvironment(t, {
    sources: [{ name: 'Newsletter', match: ['^192\\.0\\.2\\.'] }]
  });
  const file = write(
    'unaligned.xml',
    xml([record('192.0.2.7', 3, { dkim: 'fail', spf: 'fail' })])
  );
  const out = await dmarc.buildOutput([file], 'x');
  assert.equal(out.domains[0].status, 'attention');
  assert.deepEqual(out.highlights.attentionDomains, ['demo.test']);

  const empty = await dmarc.buildOutput([], 'x');
  assert.equal(empty.highlights.alignedPct, null);
  assert.equal(empty.highlights.dateBegin, null);
});

// Runs main() with the given command-line arguments, capturing the console.
async function runMain(t, args) {
  const savedArgv = process.argv;
  const saved = { log: console.log, warn: console.warn, error: console.error };
  const out = { log: [], warn: [], error: [] };
  process.argv = ['node', 'parse-dmarc.js', ...args];
  for (const k of Object.keys(out))
    console[k] = (...a) => out[k].push(a.join(' '));
  try {
    await dmarc.main();
  } finally {
    process.argv = savedArgv;
    Object.assign(console, saved);
  }
  return out;
}

test('main: usage error without files', async t => {
  mockEnvironment(t);
  await assert.rejects(runMain(t, []), /usage: node src\/parse-dmarc\.js/);
});

test('main: writes --out and prints warnings', async t => {
  mockEnvironment(t);
  const corrupt = zip(xml([record('203.0.113.1', 1)]), { deflate: false });
  corrupt.writeUInt32LE(0x12345678, 14);
  const input = write('warn.xml', corrupt);
  const outFile = path.join(dir, 'nested', 'out.json');
  const out = await runMain(t, [input, '--out', outFile]);
  assert.equal(JSON.parse(fs.readFileSync(outFile, 'utf8')).reports.length, 1);
  assert.match(out.log.join('\n'), /Parsed 1 report\(s\), 0 failed/);
  assert.match(out.warn.join('\n'), /warning: warn: ZIP CRC mismatch/);
});

test('main: without --out the JSON goes to stdout', async t => {
  mockEnvironment(t);
  const out = await runMain(t, [
    write('stdout.xml', xml([record('203.0.113.1', 1)]))
  ]);
  assert.equal(JSON.parse(out.log[0]).highlights.messages, 1);
});
