import crypto, { type KeyObject } from 'node:crypto';

// A minimal JWS signer and verifier so the comparison has no dependencies. ML-DSA uses the `alg` names
// RFC 9964 registers for JOSE. In a real app, use a maintained JOSE library.

export type Alg = 'HS256' | 'RS256' | 'ES256' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
export interface KeyPair {
  signKey: KeyObject;
  verifyKey: KeyObject;
}
interface Scheme {
  keys(): KeyPair;
  sign(data: Buffer, key: KeyObject): Buffer;
  verify(data: Buffer, key: KeyObject, signature: Buffer): boolean;
}

const pair = ({
  privateKey,
  publicKey,
}: {
  privateKey: KeyObject;
  publicKey: KeyObject;
}): KeyPair => ({
  signKey: privateKey,
  verifyKey: publicKey,
});
const mlDsa = (keys: () => KeyPair): Scheme => ({
  keys,
  sign: (data, key) => crypto.sign(null, data, key),
  verify: (data, key, sig) => crypto.verify(null, data, key, sig),
});

export const ALGS: Record<Alg, Scheme> = {
  HS256: {
    keys: () => {
      const key = crypto.createSecretKey(crypto.randomBytes(32));
      return { signKey: key, verifyKey: key };
    },
    sign: (data, key) => crypto.createHmac('sha256', key).update(data).digest(),
    verify: (data, key, sig) => {
      const want = crypto.createHmac('sha256', key).update(data).digest();
      return sig.length === want.length && crypto.timingSafeEqual(sig, want);
    },
  },
  RS256: {
    keys: () => pair(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })),
    sign: (data, key) => crypto.sign('sha256', data, key),
    verify: (data, key, sig) => crypto.verify('sha256', data, key, sig),
  },
  ES256: {
    keys: () => pair(crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })),
    sign: (data, key) => crypto.sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' }),
    verify: (data, key, sig) =>
      crypto.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig),
  },
  'ML-DSA-44': mlDsa(() => pair(crypto.generateKeyPairSync('ml-dsa-44'))),
  'ML-DSA-65': mlDsa(() => pair(crypto.generateKeyPairSync('ml-dsa-65'))),
  'ML-DSA-87': mlDsa(() => pair(crypto.generateKeyPairSync('ml-dsa-87'))),
};

const b64url = (data: string | Buffer) => Buffer.from(data).toString('base64url');

export function signJwt(alg: Alg, payload: object, key: KeyObject): string {
  const input = `${b64url(JSON.stringify({ alg, typ: 'JWT' }))}.${b64url(JSON.stringify(payload))}`;
  return `${input}.${b64url(ALGS[alg].sign(Buffer.from(input), key))}`;
}

// #region verify
export function verifyJwt(alg: Alg, token: string, key: KeyObject): Record<string, unknown> | null {
  const [header, payload, signature, ...rest] = token.split('.');
  if (!header || !payload || !signature || rest.length) return null;
  let claimed: unknown;
  try {
    claimed = JSON.parse(Buffer.from(header, 'base64url').toString());
  } catch {
    return null;
  }
  // The verifier decides the algorithm, never the token.
  if ((claimed as { alg?: unknown })?.alg !== alg) return null;
  const data = Buffer.from(`${header}.${payload}`);
  if (!ALGS[alg].verify(data, key, Buffer.from(signature, 'base64url'))) return null;
  return JSON.parse(Buffer.from(payload, 'base64url').toString());
}
// #endregion
