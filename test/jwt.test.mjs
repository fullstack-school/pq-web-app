import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ALGS, signJwt, verifyJwt } from '../src/jwt.mjs';

const payload = { sub: 'user_1', role: 'admin' };

for (const alg of Object.keys(ALGS)) {
  test(`${alg}: a signed token verifies and a tampered one doesn't`, () => {
    const { signKey, verifyKey } = ALGS[alg].keys();
    const token = signJwt(alg, payload, signKey);
    assert.deepEqual(verifyJwt(alg, token, verifyKey), payload);
    const [h, , s] = token.split('.');
    const forged = `${h}.${Buffer.from(JSON.stringify({ ...payload, role: 'owner' })).toString('base64url')}.${s}`;
    assert.equal(verifyJwt(alg, forged, verifyKey), null);
  });
}

test('the verifier refuses a token whose header names another algorithm', () => {
  const { signKey, verifyKey } = ALGS['ML-DSA-65'].keys();
  const token = signJwt('ML-DSA-65', payload, signKey);
  assert.equal(verifyJwt('ML-DSA-44', token, verifyKey), null);
});

// FIPS 204 signature sizes, which RFC 9964 repeats for JOSE.
test('ML-DSA signature sizes match FIPS 204', () => {
  for (const [alg, size] of [['ML-DSA-44', 2420], ['ML-DSA-65', 3309], ['ML-DSA-87', 4627]]) {
    const { signKey } = ALGS[alg].keys();
    const sig = signJwt(alg, payload, signKey).split('.')[2];
    assert.equal(Buffer.from(sig, 'base64url').length, size, alg);
  }
});

test('an ML-DSA-65 session token does not fit in a 4096-byte cookie', () => {
  const { signKey } = ALGS['ML-DSA-65'].keys();
  assert.ok(`session=${signJwt('ML-DSA-65', payload, signKey)}`.length > 4096);
});
