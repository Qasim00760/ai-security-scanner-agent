// CVSS v3.1 base score, computed from the vector with the formulas in the FIRST
// specification (https://www.first.org/cvss/v3.1/specification-document, section 7).
// The triage agent chooses the metric values and explains them; the number itself always
// comes from this code, so the same vector always gives the same score.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };
const ORDER = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
const ALLOWED = { AV: 'NALP', AC: 'LH', PR: 'NLH', UI: 'NR', S: 'UC', C: 'HLN', I: 'HLN', A: 'HLN' };

/** Rounds up to one decimal the way the specification does (Appendix A). */
export function roundUp(x) {
  const n = Math.round(x * 100000);
  return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
}

/** Parses "CVSS:3.1/AV:N/AC:L/..." or a bare "AV:N/AC:L/...". Returns null when invalid. */
export function parseVector(vector) {
  const parts = String(vector || '').trim().replace(/^CVSS:3\.[01]\//, '').split('/');
  const m = {};
  for (const p of parts) {
    const [k, v] = p.split(':');
    if (!ALLOWED[k] || !v || v.length !== 1 || !ALLOWED[k].includes(v)) return null;
    m[k] = v;
  }
  return ORDER.every((k) => m[k]) ? m : null;
}

export function formatVector(m) {
  return `CVSS:3.1/${ORDER.map((k) => `${k}:${m[k]}`).join('/')}`;
}

export function baseScore(vector) {
  const m = typeof vector === 'string' ? parseVector(vector) : vector;
  if (!m) return null;
  const iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
  const changed = m.S === 'C';
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * W.AV[m.AV] * W.AC[m.AC] * PR[m.S][m.PR] * W.UI[m.UI];
  if (impact <= 0) return 0;
  return changed ? roundUp(Math.min(1.08 * (impact + exploitability), 10)) : roundUp(Math.min(impact + exploitability, 10));
}

/** The qualitative rating from section 5 of the specification. */
export function rating(score) {
  if (score === null || score === undefined) return 'info';
  if (score === 0) return 'info';
  if (score < 4) return 'low';
  if (score < 7) return 'medium';
  if (score < 9) return 'high';
  return 'critical';
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
