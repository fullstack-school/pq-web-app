import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkHost } from '../src/tls.mjs';

// Needs the network. Cloudflare has negotiated hybrid post-quantum TLS at its edge since 2022.
test('a Cloudflare host negotiates X25519MLKEM768 with Node 24 defaults', async (t) => {
  let r;
  try {
    r = await checkHost('cloudflare.com');
  } catch (e) {
    if (['ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH'].includes(e.code)) return t.skip(`no network (${e.code})`);
    throw e;
  }
  assert.equal(r.protocol, 'TLSv1.3');
  assert.equal(r.group, 'X25519MLKEM768');
  assert.equal(r.postQuantum, true);
});
