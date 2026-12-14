'use strict';

/**
 * Argument parsing for scripts whose only flag is --dry-run. Anything else is
 * an error: a mistyped flag must never turn a dry run into a real one.
 */
function parseDryRun(argv) {
  const unknown = argv.filter(arg => arg !== '--dry-run');
  if (unknown.length > 0) {
    throw new Error(`Unknown argument: ${unknown.join(' ')}`);
  }
  return argv.includes('--dry-run');
}

module.exports = { parseDryRun };
