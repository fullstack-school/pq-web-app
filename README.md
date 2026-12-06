# pq-web-app

[![ci](https://github.com/fullstack-school/pq-web-app/actions/workflows/ci.yml/badge.svg)](https://github.com/fullstack-school/pq-web-app/actions/workflows/ci.yml) [![Node 24.7+](https://img.shields.io/badge/node-24.7%2B-2f6f4f)](https://nodejs.org) [![Article](https://img.shields.io/badge/article-fullstack.school-2f6f4f)](https://fullstack.school/post-quantum-web-app/) [![Open in Codespaces](https://img.shields.io/badge/open_in-Codespaces-24292f?logo=github&logoColor=white)](https://codespaces.new/fullstack-school/pq-web-app)

Checks whether a server negotiates post-quantum TLS, and measures what ML-DSA does to your JWTs.

<!-- run compare -->
```console
$ npm run --silent check-tls -- cloudflare.com github.com api.anthropic.com
PQ   cloudflare.com:443           TLSv1.3  X25519MLKEM768
NOPQ github.com:443               TLSv1.3  X25519
PQ   api.anthropic.com:443        TLSv1.3  X25519MLKEM768
```

## What it shows

These are the measurements behind [Post-quantum crypto for web apps: what to change first](https://fullstack.school/post-quantum-web-app/), run on 5 December 2026:

- 7 of 12 well-known hosts already pick the hybrid key exchange `X25519MLKEM768`. GitHub, Stripe and the npm registry still pick classical `X25519`.
- An ML-DSA-65 session token is 4,587 bytes. Browsers only have to support 4,096 bytes per cookie, so it won't fit. ML-DSA-44 fits, at 3,402 bytes.
- Signing with ML-DSA-65 takes about as long as RS256, and verifying takes tens of microseconds. Size is the cost, not speed.

## Run it

Needs Node 24.7 or later, which runs the TypeScript directly and signs ML-DSA in `node:crypto`. No build step.

```bash
git clone https://github.com/fullstack-school/pq-web-app.git && cd pq-web-app
npm install
npm test
npm run check-tls -- your-domain.com api.your-domain.com
```

The benchmark prints a table for your machine:

<!-- run -->
```console
$ npm run --silent bench-tokens
Apple M5 Max, Darwin arm64, Node v24.22.0, OpenSSL 3.5.8, 500 runs

| alg | signature (bytes) | token (bytes) | fits a 4 KB cookie | sign (median µs) | verify (median µs) |
|---|---|---|---|---|---|
| HS256 | 32 | 212 | yes | 3 | 3 |
| RS256 | 256 | 511 | yes | 319 | 12 |
| ES256 | 64 | 255 | yes | 14 | 35 |
| ML-DSA-44 | 2420 | 3402 | yes | 217 | 49 |
| ML-DSA-65 | 3309 | 4587 | no | 321 | 74 |
| ML-DSA-87 | 4627 | 6345 | no | 381 | 116 |
```

## Use it in your project

Watch your own hosts. This workflow downloads the check's three files at a fixed tag and fails, once a week, while any host still uses classical key exchange:

```yaml
# .github/workflows/pq-tls.yml
name: pq-tls
on:
  schedule: [{ cron: '0 6 * * 1' }]
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with: { node-version: 24 }
      - run: |
          for f in runtime.ts tls.ts check-tls.ts; do
            curl -fsSLO "https://raw.githubusercontent.com/fullstack-school/pq-web-app/v1.1.0/src/$f"
          done
          node check-tls.ts --strict example.com api.example.com
```

Pin the algorithm in your token verifier. When the token's header chooses, an attacker chooses:

<!-- include: src/jwt.ts#verify -->
```ts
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
```

## How it works

| File | What it does |
|---|---|
| [`src/tls.ts`](src/tls.ts) | Opens a TLS connection with Node's defaults and reads the negotiated group with `getEphemeralKeyInfo()` |
| [`src/check-tls.ts`](src/check-tls.ts) | The command line: one line per host; `--strict` exits 1 on a classical host |
| [`src/jwt.ts`](src/jwt.ts) | A minimal JWS signer and verifier for HS256, RS256, ES256 and ML-DSA-44, -65 and -87 |
| [`src/bench-tokens.ts`](src/bench-tokens.ts) | Signs the same five-claim token with each algorithm and reports sizes and median times |
| [`src/runtime.ts`](src/runtime.ts) | Refuses to run on Node before 24.7 (ML-DSA in `node:crypto`) or OpenSSL before 3.5, which never offers the hybrid group and would report every host as classical |

The check reads the group from the live connection:

<!-- include: src/tls.ts#check -->
```ts
const options = { host, port, servername: host, timeout: timeoutMs };
const socket = tls.connect(options, () => {
  const key = socket.getEphemeralKeyInfo();
  const group = key && 'name' in key ? String(key.name) : null;
  resolve({
    host,
    port,
    protocol: socket.getProtocol(),
    group,
    postQuantum: group !== null && PQ_GROUPS.includes(group),
  });
  socket.end();
});
```

## What the tests prove

- Every algorithm verifies its own tokens and rejects a token whose claims were edited.
- The verifier refuses a token whose header names a different algorithm from the one it expects.
- Malformed tokens return nothing instead of throwing.
- ML-DSA signatures are the sizes FIPS 204 specifies: 2,420, 3,309 and 4,627 bytes.
- An ML-DSA-65 session token is over 4,096 bytes; an ML-DSA-44 one is under.
- `--strict` exits 1 when a host uses classical key exchange, and a host that can't be reached exits 2.
- Node before 24.7 or OpenSSL before 3.5 is refused, so an old OpenSSL can't report a false NOPQ.
- A Cloudflare host negotiates `X25519MLKEM768` with Node 24's defaults (needs the network).

## Limits

- `src/jwt.ts` exists to measure, not to ship. Use a maintained JOSE library in a real app.
- `check-tls` reports what your network path negotiates. A CDN can answer differently by region, and a proxy in between changes the result.
- Timings depend on the machine; sizes don't.

MIT licence. Questions and corrections: [open an issue](https://github.com/fullstack-school/pq-web-app/issues).
