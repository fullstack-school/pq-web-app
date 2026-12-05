import tls from 'node:tls';

// The hybrid post-quantum TLS 1.3 groups (RFC 10024). X25519MLKEM768 is the one browsers and CDNs use.
export const PQ_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];

// Connect with Node's default TLS settings (Node 24 offers X25519MLKEM768 first) and report the group the
// server picked. If the server supports a hybrid group it picks it; otherwise it falls back to X25519 or a curve.
export function checkHost(host, { port = 443, timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const options = { host, port, servername: host, timeout: timeoutMs };
    const socket = tls.connect(options, () => {
      const group = socket.getEphemeralKeyInfo()?.name ?? null;
      resolve({
        host,
        port,
        protocol: socket.getProtocol(),
        group,
        postQuantum: PQ_GROUPS.includes(group),
      });
      socket.end();
    });
    socket.on('timeout', () => socket.destroy(new Error(`timed out after ${timeoutMs} ms`)));
    socket.on('error', reject);
  });
}
