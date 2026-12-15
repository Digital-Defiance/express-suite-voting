/**
 * Minimal console muting helper for specs (replaces the suite test-utils
 * dependency so the voting package stays a leaf).
 */
export async function withConsoleMocks<T>(
  options: { mute?: boolean },
  fn: () => Promise<T> | T,
): Promise<T> {
  const mute = options?.mute !== false;
  const methods = ['log', 'info', 'warn', 'error', 'debug'] as const;
  const originals = methods.map((m) => console[m]);
  if (mute) {
    for (const m of methods) console[m] = () => undefined;
  }
  try {
    return await fn();
  } finally {
    methods.forEach((m, i) => {
      console[m] = originals[i];
    });
  }
}
