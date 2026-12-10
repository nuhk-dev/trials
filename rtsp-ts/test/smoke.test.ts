import test from 'node:test';
import assert from 'node:assert/strict';
import { parseHostPort, clamp } from '../src/util.ts';

test('parseHostPort', () => {
  assert.deepEqual(parseHostPort('127.0.0.1:554'), { host: '127.0.0.1', port: 554 });
  assert.deepEqual(parseHostPort('rec:9000'), { host: 'rec', port: 9000 });
  assert.equal(parseHostPort(''), null);
  assert.equal(parseHostPort('nocolon'), null);
  assert.equal(parseHostPort('h:0'), null);
  assert.equal(parseHostPort('h:99999'), null);
  assert.equal(parseHostPort('h:abc'), null);
});

test('clamp', () => {
  assert.equal(clamp(5, 1, 10), 5);
  assert.equal(clamp(-1, 0, 10), 0);
  assert.equal(clamp(100, 0, 10), 10);
});
