// Things every agent shares: the house style for anything a person reads, and small helpers.

export const PLAIN_STYLE = `Write for the person who has to fix the site, who may not be a security expert.
Use short, plain sentences. Explain any technical term the first time it appears.
No marketing words (robust, seamless, cutting-edge, leverage, comprehensive), no emoji, no exclamation marks.
Never claim more than the evidence shows. If something was not tested, say so.`;

export const SAFETY_RULES = `This system only detects and reports known issues on a site whose owner has proved control of it.
It never exploits anything, never tries passwords, never sends attack payloads, never load tests, and never changes anything on the target.`;

export const clip = (text, n) => {
  const s = String(text ?? '');
  return s.length > n ? `${s.slice(0, n)}...` : s;
};

/** A compact JSON string for prompts, with long strings and lists cut down. */
export function compact(value, { maxString = 300, maxItems = 40 } = {}) {
  const walk = (v) => {
    if (typeof v === 'string') return clip(v, maxString);
    if (Array.isArray(v)) return v.slice(0, maxItems).map(walk);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    return v;
  };
  return JSON.stringify(walk(value));
}
