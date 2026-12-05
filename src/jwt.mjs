import crypto from 'node:crypto';

// A minimal JWS compact signer and verifier for the algorithms we compare. ML-DSA uses the `alg` names
// registered by RFC 9964 (ML-DSA-44, ML-DSA-65, ML-DSA-87). For real apps use a maintained JOSE library.
const b64u = (buf) => Buffer.from(buf).toString('base64url');

export const ALGS = {
  HS256: { keys: () => { const k = crypto.randomBytes(32); return { signKey: k, verifyKey: k }; },
    sign: (data, key) => crypto.createHmac('sha256', key).update(data).digest(),
    verify: (data, key, sig) => { const want = crypto.createHmac('sha256', key).update(data).digest(); return sig.length === want.length && crypto.timingSafeEqual(sig, want); } },
  RS256: { keys: () => pair('rsa', { modulusLength: 2048 }),
    sign: (data, key) => crypto.sign('sha256', data, key),
    verify: (data, key, sig) => crypto.verify('sha256', data, key, sig) },
  ES256: { keys: () => pair('ec', { namedCurve: 'P-256' }),
    sign: (data, key) => crypto.sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' }),
    verify: (data, key, sig) => crypto.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig) },
  ...Object.fromEntries(['44', '65', '87'].map((n) => [`ML-DSA-${n}`, {
    keys: () => pair(`ml-dsa-${n}`),
    sign: (data, key) => crypto.sign(null, data, key),
    verify: (data, key, sig) => crypto.verify(null, data, key, sig),
  }])),
};

function pair(type, options) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync(type, options);
  return { signKey: privateKey, verifyKey: publicKey };
}

export function signJwt(alg, payload, key) {
  const a = ALGS[alg];
  if (!a) throw new Error(`unsupported alg ${alg}`);
  const input = `${b64u(JSON.stringify({ alg, typ: 'JWT' }))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(a.sign(Buffer.from(input), key))}`;
}

// Returns the payload if the signature is valid for `alg`, otherwise null. The header's alg must match the
// expected one: never let the token choose its own algorithm.
export function verifyJwt(alg, token, key) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  let header;
  try { header = JSON.parse(Buffer.from(h, 'base64url')); } catch { return null; }
  if (header.alg !== alg) return null;
  if (!ALGS[alg].verify(Buffer.from(`${h}.${p}`), key, Buffer.from(s, 'base64url'))) return null;
  return JSON.parse(Buffer.from(p, 'base64url'));
}
