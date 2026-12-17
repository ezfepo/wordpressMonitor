'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runWithConcurrency } = require('../src/lib/concurrency');

test('runWithConcurrency: keeps the input order in the results', async () => {
  const delays = [30, 5, 20, 1];
  const out = await runWithConcurrency(delays, 2, async (ms, i) => {
    await new Promise(resolve => setTimeout(resolve, ms));
    return `${i}:${ms}`;
  });
  assert.deepEqual(out, ['0:30', '1:5', '2:20', '3:1']);
});

test('runWithConcurrency: never exceeds the limit', async () => {
  let running = 0;
  let peak = 0;
  await runWithConcurrency([1, 2, 3, 4, 5, 6], 3, async () => {
    running++;
    peak = Math.max(peak, running);
    await new Promise(resolve => setTimeout(resolve, 5));
    running--;
  });
  assert.equal(peak, 3);
});

test('runWithConcurrency: empty input and a limit above the item count', async () => {
  assert.deepEqual(await runWithConcurrency([], 5, async x => x), []);
  assert.deepEqual(await runWithConcurrency([7], 10, async x => x * 2), [14]);
});

test('runWithConcurrency: a rejection propagates', async () => {
  await assert.rejects(
    runWithConcurrency([1, 2], 2, async x => {
      if (x === 2) throw new Error('boom');
      return x;
    }),
    /boom/
  );
});
