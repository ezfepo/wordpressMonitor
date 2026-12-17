'use strict';

const { EventEmitter } = require('node:events');

/**
 * Fake ssh2 connection. `handler(command)` returns { code?, stdout?, stderr? }
 * (or a promise of it) for every remote command, so the security checks run
 * end to end without a server. Every command is recorded in `conn.commands`.
 */
function fakeConn(handler) {
  const commands = [];
  return {
    commands,
    exec(command, callback) {
      commands.push(command);
      Promise.resolve(handler(command)).then(
        res => {
          const { code = 0, stdout = '', stderr = '' } = res || {};
          const stream = new EventEmitter();
          stream.stderr = new EventEmitter();
          stream.close = () => {};
          callback(null, stream);
          setImmediate(() => {
            if (stdout) stream.emit('data', Buffer.from(stdout));
            if (stderr) stream.stderr.emit('data', Buffer.from(stderr));
            stream.emit('close', code);
          });
        },
        err => callback(err)
      );
    }
  };
}

// What `wp eval` prints for a value returned by common.wpEval().
const wpOut = value => ({
  stdout: `noise\n@@WPMSEC@@${JSON.stringify(value)}@@WPMSEC@@\n`
});

const SITE = {
  name: 'demo',
  sshHost: 'example.test',
  sshUser: 'u1',
  wpPath: '/home/u1/domains/demo.test/public_html'
};

// A check context with the built-in security defaults (never reads config.json).
function makeCtx(overrides = {}) {
  const { DEFAULTS } = require('../src/lib/security/config');
  return {
    site: SITE,
    conn: fakeConn(() => ({})),
    config: structuredClone(DEFAULTS),
    baseline: null,
    shared: {},
    ...overrides
  };
}

const severities = result => result.findings.map(f => f.severity);
const messages = result => result.findings.map(f => f.message);
const has = (result, severity, fragment) =>
  result.findings.some(
    f => f.severity === severity && f.message.includes(fragment)
  );

module.exports = { fakeConn, wpOut, SITE, makeCtx, severities, messages, has };
