import assert from 'node:assert/strict';
import { test } from 'node:test';
import { exitCode, line } from '../src/check-tls.ts';
import { checkHost, type TlsResult } from '../src/tls.ts';

const pq: TlsResult = {
  host: 'a.test',
  port: 443,
  protocol: 'TLSv1.3',
  group: 'X25519MLKEM768',
  postQuantum: true,
};
const classical: TlsResult = { ...pq, host: 'b.test', group: 'X25519', postQuantum: false };

test('exit codes: 0 when every host answers, 1 with --strict and a classical host, 2 when one fails', () => {
  assert.equal(exitCode([pq, classical], false), 0);
  assert.equal(exitCode([pq, classical], true), 1);
  assert.equal(exitCode([pq], true), 0);
  assert.equal(exitCode([pq, new Error('timeout')], false), 2);
});

test('each line says PQ or NOPQ, the host, the protocol and the group', () => {
  assert.match(line(pq), /^PQ\s+a\.test:443\s+TLSv1\.3\s+X25519MLKEM768$/);
  assert.match(line(classical), /^NOPQ\s+b\.test:443\s+TLSv1\.3\s+X25519$/);
});

// Needs the network. Cloudflare's edge has offered hybrid post-quantum key exchange since 2022.
test('a Cloudflare host negotiates X25519MLKEM768 with Node 24 defaults', async (t) => {
  let r: TlsResult;
  try {
    r = await checkHost('cloudflare.com');
  } catch (e) {
    const code = (e as { code?: string }).code ?? '';
    if (['ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH'].includes(code))
      return t.skip(`no network (${code})`);
    throw e;
  }
  assert.equal(r.protocol, 'TLSv1.3');
  assert.equal(r.group, 'X25519MLKEM768');
  assert.equal(r.postQuantum, true);
});
