import test from 'node:test';
import assert from 'node:assert/strict';
import { sum } from '../src/util.ts';

test('smoke: types are stripped and modules load', () => {
  assert.equal(sum(2, 3), 5);
});
