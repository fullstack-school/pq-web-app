// npm run bench-tokens: token sizes and median sign/verify times per algorithm, with the machine it ran on.
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { ALGS, signJwt, verifyJwt } from './jwt.mjs';

const RUNS = Number(process.env.RUNS ?? 500);
// A typical session token's claims.
const payload = { sub: 'user_8f14e45f', email: 'ada@example.com', role: 'admin', iat: 1764892800, exp: 1764896400 };
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };
const COOKIE_LIMIT = 4096; // bytes per cookie that browsers must support at least (RFC 6265, section 6.1)

console.log(`${os.cpus()[0].model}, ${os.type()} ${os.release()} ${os.arch()}, Node ${process.version}, OpenSSL ${process.versions.openssl}, ${RUNS} runs each\n`);
console.log('| alg | signature (bytes) | token (bytes) | fits a 4 KB cookie | sign (median µs) | verify (median µs) |');
console.log('|---|---|---|---|---|---|');
for (const alg of Object.keys(ALGS)) {
  const { signKey, verifyKey } = ALGS[alg].keys();
  const token = signJwt(alg, payload, signKey);
  const sigBytes = Buffer.from(token.split('.')[2], 'base64url').length;
  const cookie = `session=${token}`.length;
  const signT = [], verifyT = [];
  for (let i = 0; i < RUNS; i++) {
    let t = performance.now(); signJwt(alg, payload, signKey); signT.push(performance.now() - t);
    t = performance.now(); verifyJwt(alg, token, verifyKey); verifyT.push(performance.now() - t);
  }
  const us = (ms) => Math.round(ms * 1000);
  console.log(`| ${alg} | ${sigBytes} | ${token.length} | ${cookie <= COOKIE_LIMIT ? 'yes' : 'no'} | ${us(median(signT))} | ${us(median(verifyT))} |`);
}
