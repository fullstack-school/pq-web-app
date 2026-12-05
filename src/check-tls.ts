// node src/check-tls.ts [--strict] <host[:port]> [...]
// Prints the key exchange each host picks. Exit 0 when every host answered; with --strict, exit 1 when any
// host still uses classical key exchange (for a scheduled CI job). Exit 2 when a host can't be reached.
import { requireRuntime } from './runtime.ts';
import { checkHost, type TlsResult } from './tls.ts';

export function line(r: TlsResult): string {
  return `${r.postQuantum ? 'PQ  ' : 'NOPQ'} ${`${r.host}:${r.port}`.padEnd(28)} ${r.protocol ?? '?'}  ${r.group ?? '?'}`;
}

export function exitCode(results: (TlsResult | Error)[], strict: boolean): number {
  if (results.some((r) => r instanceof Error)) return 2;
  if (strict && results.some((r) => !(r as TlsResult).postQuantum)) return 1;
  return 0;
}

if (import.meta.main) {
  requireRuntime();
  const args = process.argv.slice(2);
  const strict = args.includes('--strict');
  const hosts = args.filter((a) => !a.startsWith('--'));
  if (!hosts.length) {
    console.error('usage: node src/check-tls.ts [--strict] <host[:port]> [...]');
    process.exit(2);
  }
  const results: (TlsResult | Error)[] = [];
  for (const arg of hosts) {
    const [host = arg, port = '443'] = arg.split(':');
    try {
      const r = await checkHost(host, { port: Number(port) });
      console.log(line(r));
      results.push(r);
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      console.log(`ERR  ${`${host}:${port}`.padEnd(28)} ${err.message}`);
      results.push(err);
    }
  }
  process.exit(exitCode(results, strict));
}
