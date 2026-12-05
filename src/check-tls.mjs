// npm run check-tls -- example.com [api.example.com:8443 ...]
import { checkHost } from './tls.mjs';

const hosts = process.argv.slice(2);
if (!hosts.length) {
  console.error('usage: npm run check-tls -- <host[:port]> [...]');
  process.exit(2);
}
let classical = 0;
for (const arg of hosts) {
  const [host, port = '443'] = arg.split(':');
  try {
    const r = await checkHost(host, { port: Number(port) });
    if (!r.postQuantum) classical += 1;
    console.log(`${r.postQuantum ? 'PQ  ' : 'NOPQ'} ${host}:${port}  ${r.protocol}  ${r.group}`);
  } catch (e) {
    classical += 1;
    console.log(`ERR  ${host}:${port}  ${e.message}`);
  }
}
process.exit(classical ? 1 : 0);
