import tls from 'node:tls';

/** The hybrid post-quantum key exchange groups for TLS 1.3 (RFC 10024). Browsers and CDNs use X25519MLKEM768. */
export const PQ_GROUPS: readonly string[] = [
  'X25519MLKEM768',
  'SecP256r1MLKEM768',
  'SecP384r1MLKEM1024',
];

export interface TlsResult {
  host: string;
  port: number;
  protocol: string | null;
  group: string | null;
  postQuantum: boolean;
}

/**
 * Connects with Node's default TLS settings and reports the key exchange group the server picked.
 * Node 24 offers X25519MLKEM768 first, so a server that supports it picks it; one that doesn't falls back
 * to X25519 or an elliptic curve.
 */
export function checkHost(
  host: string,
  { port = 443, timeoutMs = 10_000 } = {},
): Promise<TlsResult> {
  return new Promise((resolve, reject) => {
    // #region check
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
    // #endregion
    socket.on('timeout', () => socket.destroy(new Error(`timed out after ${timeoutMs} ms`)));
    socket.on('error', reject);
  });
}
