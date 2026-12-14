'use strict';

/**
 * Repo root = the closest folder upwards that has package.json. A search, not
 * a fixed '..', because the code runs from src/ and also bundled from
 * artifacts/release/.
 */

const fs = require('node:fs');
const path = require('node:path');

let dir = __dirname;
while (
  !fs.existsSync(path.join(dir, 'package.json')) &&
  dir !== path.dirname(dir)
) {
  dir = path.dirname(dir);
}

module.exports = { ROOT: dir };
