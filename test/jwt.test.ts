import assert from 'node:assert/strict';
import { test } from 'node:test';
import { COOKIE_LIMIT, measure } from '../src/bench-tokens.ts';
import { ALGS, type Alg, signJwt, verifyJwt } from '../src/jwt.ts';

const payload = { sub: 'user_1', role: 'admin' };
const forge = (token: string) => {
  const [h, , s] = token.split('.');
  const p = Buffer.from(JSON.stringify({ ...payload, role: 'owner' })).toString('base64url');
  return `${h}.${p}.${s}`;
};

for (const alg of Object.keys(ALGS) as Alg[]) {
  test(`${alg}: a signed token verifies, and an edited one doesn't`, () => {
    const { signKey, verifyKey } = ALGS[alg].keys();
    const token = signJwt(alg, payload, signKey);
    assert.deepEqual(verifyJwt(alg, token, verifyKey), payload);
    assert.equal(verifyJwt(alg, forge(token), verifyKey), null);
  });
}

test('the verifier, not the token, picks the algorithm', () => {
  const { signKey, verifyKey } = ALGS['ML-DSA-65'].keys();
  const token = signJwt('ML-DSA-65', payload, signKey);
  assert.equal(verifyJwt('ML-DSA-44', token, verifyKey), null);
});

test('malformed tokens are rejected, not thrown', () => {
  const { verifyKey } = ALGS.HS256.keys();
  for (const bad of ['', 'a.b', 'a.b.c.d', '!!!.e30.sig'])
    assert.equal(verifyJwt('HS256', bad, verifyKey), null);
});

test('ML-DSA signature sizes match FIPS 204', () => {
  const sizes: [Alg, number][] = [
    ['ML-DSA-44', 2420],
    ['ML-DSA-65', 3309],
    ['ML-DSA-87', 4627],
  ];
  for (const [alg, size] of sizes) assert.equal(measure(alg, 1).signatureBytes, size, alg);
});

test(`an ML-DSA-65 session token does not fit a ${COOKIE_LIMIT}-byte cookie; ML-DSA-44 does`, () => {
  assert.equal(measure('ML-DSA-65', 1).fitsCookie, false);
  assert.equal(measure('ML-DSA-44', 1).fitsCookie, true);
});
