'use strict';

/**
 * Bundles every script in src/ with its dependencies into
 * artifacts/release/, so the daily run does not need node_modules.
 */

const fs = require('node:fs');
const path = require('node:path');
const esbuild = require('esbuild');

const root = path.resolve(__dirname, '..');
const src = path.join(root, 'src');
const outdir = path.join(root, 'artifacts', 'release');

fs.rmSync(outdir, { recursive: true, force: true });
esbuild.buildSync({
  entryPoints: fs
    .readdirSync(src)
    .filter(file => file.endsWith('.js'))
    .map(file => path.join(src, file)),
  outdir,
  bundle: true,
  platform: 'node',
  target: 'node24',
  // Optional native add-ons of ssh2; it falls back to plain JS without them.
  external: ['cpu-features', '*.node'],
  logLevel: 'warning'
});
// Written last: the runner rebuilds when it is missing or older than src/.
fs.writeFileSync(path.join(outdir, '.built'), new Date().toISOString());
