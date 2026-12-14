export const quote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
export const commandLine = (bin, args) => [bin, ...args].map(quote).join(' ');

/** Reads Nuclei's JSON stats lines and returns the latest progress, if any. */
export function lastProgress(statsText) {
  const lines = String(statsText || '').trim().split('\n').reverse();
  for (const line of lines) {
    try {
      const s = JSON.parse(line);
      if (s && (s.percent !== undefined || s.requests !== undefined)) {
        return { percent: Number(s.percent) || 0, requests: Number(s.requests) || 0, total: Number(s.total) || 0, matched: Number(s.matched) || 0, templates: Number(s.templates) || 0, errors: Number(s.errors) || 0 };
      }
    } catch {
      /* not a stats line */
    }
  }
  return null;
}
