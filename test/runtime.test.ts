import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runtimeProblem } from '../src/runtime.ts';

test('Node 24.7+ with OpenSSL 3.5+ can run the checks', () => {
  assert.equal(runtimeProblem('v24.7.0', '3.5.0'), null);
  assert.equal(runtimeProblem('v26.1.0', '3.6.2'), null);
});

test('an older Node or OpenSSL is refused, not trusted', () => {
  assert.match(runtimeProblem('v22.19.0', '3.0.17') ?? '', /Node v22\.19\.0 is too old/);
  assert.match(runtimeProblem('v24.6.0', '3.5.1') ?? '', /too old/);
  assert.match(runtimeProblem('v24.22.0', '3.0.17') ?? '', /OpenSSL 3\.0\.17 is too old/);
});
