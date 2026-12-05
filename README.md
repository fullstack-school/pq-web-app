# pq-web-app

Two checks for the post-quantum question in a web app, from the fullstack.school article
[Post-quantum crypto for web apps: what to change first](https://fullstack.school/post-quantum-web-app/).

- **`check-tls`** connects to a host with Node's default TLS settings and prints the key exchange the server picked.
  `X25519MLKEM768` means hybrid post-quantum TLS; `X25519` means classical only.
- **`bench-tokens`** signs and verifies the same session token with HS256, RS256, ES256 and ML-DSA-44/65/87, and
  prints each token's size, whether it fits a 4 KB cookie, and the median sign and verify times on your machine.

Needs Node 24.7 or later (ML-DSA in `node:crypto`).

```bash
npm run check-tls -- example.com api.example.com
npm run bench-tokens
npm test
```

`src/jwt.mjs` is a minimal JWS signer so the comparison has no dependencies. Use a maintained JOSE library in a real
app.

MIT licence.
