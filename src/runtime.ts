// Older runtimes give wrong answers rather than errors: a client on OpenSSL 3.0 never offers
// X25519MLKEM768, so every server looks classical. Refuse to run instead.

const atLeast = (have: string, want: number[]) => {
  const parts = have
    .replace(/^v/, '')
    .split('.')
    .map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < want.length; i++) {
    const h = parts[i] ?? 0;
    const w = want[i] ?? 0;
    if (h !== w) return h > w;
  }
  return true;
};

/** Why this runtime can't run the checks, or null when it can. */
export function runtimeProblem(
  node = process.version,
  openssl = process.versions.openssl,
): string | null {
  if (!atLeast(node, [24, 7]))
    return `Node ${node} is too old: use Node 24.7 or later (ML-DSA signing in node:crypto needs it)`;
  if (!atLeast(openssl, [3, 5]))
    return `OpenSSL ${openssl} is too old: it never offers X25519MLKEM768, so every host would look classical`;
  return null;
}

export function requireRuntime(): void {
  const problem = runtimeProblem();
  if (problem) {
    console.error(problem);
    process.exit(2);
  }
}
