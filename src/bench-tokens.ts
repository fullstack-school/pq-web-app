// node src/bench-tokens.ts: each algorithm's token size, whether it fits a 4 KB cookie, and the median
// sign and verify times on this machine. RUNS sets the iterations (default 500).
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { ALGS, type Alg, signJwt, verifyJwt } from './jwt.ts';
import { requireRuntime } from './runtime.ts';

/** Browsers must support at least 4,096 bytes per cookie, name and attributes included (RFC 6265, 6.1). */
export const COOKIE_LIMIT = 4096;
/** A typical session token's claims. */
export const PAYLOAD = {
  sub: 'user_8f14e45f',
  email: 'ada@example.com',
  role: 'admin',
  iat: 1764892800,
  exp: 1764896400,
};

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] ?? 0;

export function measure(alg: Alg, runs: number) {
  const { signKey, verifyKey } = ALGS[alg].keys();
  const token = signJwt(alg, PAYLOAD, signKey);
  const sign: number[] = [];
  const verify: number[] = [];
  for (let i = 0; i < runs; i++) {
    let t = performance.now();
    signJwt(alg, PAYLOAD, signKey);
    sign.push(performance.now() - t);
    t = performance.now();
    verifyJwt(alg, token, verifyKey);
    verify.push(performance.now() - t);
  }
  return {
    alg,
    signatureBytes: Buffer.from(token.split('.')[2] ?? '', 'base64url').length,
    tokenBytes: token.length,
    fitsCookie: `session=${token}`.length <= COOKIE_LIMIT,
    signMicros: Math.round(median(sign) * 1000),
    verifyMicros: Math.round(median(verify) * 1000),
  };
}

if (import.meta.main) {
  requireRuntime();
  const runs = Number(process.env.RUNS ?? 500);
  const cpu = os.cpus()[0]?.model ?? os.arch();
  console.log(
    `${cpu}, ${os.type()} ${os.arch()}, Node ${process.version}, OpenSSL ${process.versions.openssl}, ${runs} runs\n`,
  );
  console.log(
    '| alg | signature (bytes) | token (bytes) | fits a 4 KB cookie | sign (median µs) | verify (median µs) |',
  );
  console.log('|---|---|---|---|---|---|');
  for (const alg of Object.keys(ALGS) as Alg[]) {
    const m = measure(alg, runs);
    console.log(
      `| ${alg} | ${m.signatureBytes} | ${m.tokenBytes} | ${m.fitsCookie ? 'yes' : 'no'} | ${m.signMicros} | ${m.verifyMicros} |`,
    );
  }
}
