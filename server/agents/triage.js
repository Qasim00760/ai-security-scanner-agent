// Analysis and triage agent. Goes through every result from the scan, decides whether it is a
// genuine issue or a false alarm, asks for a closer look when the evidence is not enough, and
// rates each genuine finding with a CVSS 3.1 vector. The score is then computed by code from
// that vector, so a finding is rated by its real impact on this site, not by the tool's label.
import { ask } from '../lib/llm.js';
import { fromNuclei } from '../lib/catalog.js';
import { parseVector, formatVector, baseScore, rating, SEVERITY_ORDER } from '../lib/cvss.js';
import { SAFETY_RULES, PLAIN_STYLE, compact, clip } from './shared.js';
import { baselineChecks } from './scanning.js';

// Nuclei's missing-headers template reports one match per header. These overlap with the
// built-in checks, so a header found by both becomes one finding confirmed by two tools.
const HEADER_TO_CHECK = {
  'strict-transport-security': 'hsts-missing',
  'content-security-policy': 'csp-missing',
  'x-frame-options': 'clickjacking',
  'x-content-type-options': 'nosniff-missing',
  'referrer-policy': 'referrer-policy-missing',
  'permissions-policy': 'permissions-policy-missing',
};

export function parseJsonl(text) {
  return String(text || '')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

/** Merges built-in and Nuclei results into one list of candidates, without duplicates. */
export function buildCandidates(scan) {
  const baseline = baselineChecks(scan);
  const byCheck = new Map(baseline.map((b) => [b.checkId, { ...b, sources: ['built-in checks'] }]));
  const nuclei = parseJsonl(scan.raw?.nuclei).map(fromNuclei);
  const technologies = [];
  const grouped = new Map();

  for (const n of nuclei) {
    const tags = n.tags.map((t) => String(t).trim());
    // Informational fingerprints (software in use, TLS version, certificate issuer) are facts about the
    // site, not issues, so they go to the technology list instead of triage.
    if ((tags.includes('tech') || n.type === 'ssl') && ['info', 'unknown'].includes(n.toolSeverity)) {
      technologies.push({ name: n.matcher ? `${n.title}: ${n.matcher}` : n.title, extracted: n.extracted });
      continue;
    }
    const mapped = n.templateId === 'http-missing-security-headers' && HEADER_TO_CHECK[n.matcher];
    if (mapped) {
      if (byCheck.has(mapped)) byCheck.get(mapped).sources.push('Nuclei');
      continue;
    }
    const g = grouped.get(n.templateId) || { ...n, matchers: [], matchedAts: [] };
    if (n.matcher && !g.matchers.includes(n.matcher)) g.matchers.push(n.matcher);
    if (n.matchedAt && !g.matchedAts.includes(n.matchedAt)) g.matchedAts.push(n.matchedAt);
    grouped.set(n.templateId, g);
  }

  const list = [];
  for (const b of byCheck.values()) {
    list.push({ source: 'baseline', checkId: b.checkId, title: b.title, evidence: b.evidence, defaultVector: b.vector, references: b.references, toolSeverity: 'n/a', foundBy: b.sources });
  }
  for (const g of grouped.values()) {
    const cvss = g.classification?.['cvss-metrics'];
    list.push({
      source: 'nuclei',
      templateId: g.templateId,
      title: g.matchers.length ? `${g.title} (${g.matchers.slice(0, 6).join(', ')})` : g.title,
      evidence: clip([g.description, g.matchedAts.length && `Matched at: ${g.matchedAts.slice(0, 3).join(', ')}`, g.extracted?.length && `Extracted: ${g.extracted.join(', ')}`].filter(Boolean).join(' '), 600),
      description: clip(g.description, 400),
      remediation: clip(g.remediation, 400),
      defaultVector: parseVector(cvss) ? cvss : null,
      cve: g.classification?.['cve-id'] || null,
      references: g.references,
      toolSeverity: g.toolSeverity,
      matchedAt: g.matchedAts[0] || null,
      foundBy: ['Nuclei'],
    });
  }
  return { candidates: list.slice(0, 80).map((c, i) => ({ key: `F${i + 1}`, ...c })), technologies: technologies.slice(0, 40) };
}

const SYSTEM = `You are the analysis and triage agent in a website security assessment team.
${SAFETY_RULES}
Scanners report false alarms. For every candidate, decide:
- "genuine": the evidence shows the issue really applies to this site.
- "false_positive": the evidence does not support it, it is expected behaviour, or it cannot matter on this site
  (for example a header that only matters for pages that do not exist here, or a match on a generic error page).
- "needs_check": you cannot decide from the evidence; say exactly what should be looked at again.
How hard an issue is to fix, or whether the site's host limits the fix, has nothing to do with whether it is genuine.
Never mark an issue a false alarm for that reason; the reporting agent handles fix options.
For each genuine candidate, choose a CVSS 3.1 base vector (AV, AC, PR, UI, S, C, I, A) that reflects the real impact
on this site, not the tool's label. Missing hardening headers usually have low impact; use C:N/I:N/A:N for purely
informational items. Explain the vector in one sentence.
${PLAIN_STYLE}
Reply with JSON:
{ "decisions": [ { "key": "F1", "verdict": "genuine|false_positive|needs_check", "reason": "one or two sentences",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N or null", "vector_reason": "one sentence", "check": "what to look at again, for needs_check" } ] }`;

function describe(c) {
  return { key: c.key, title: c.title, found_by: c.foundBy, tool_severity: c.toolSeverity, evidence: c.evidence, cve: c.cve || undefined, suggested_vector: c.defaultVector || undefined };
}

/** First pass over every candidate. */
export async function review(scan, candidates, { instruction, closerLook } = {}) {
  const user = `Website: ${scan.url}
What reconnaissance found: ${compact(scan.recon_brief, { maxString: 200 })}
Candidates:
${JSON.stringify(candidates.map(describe))}
${closerLook ? `\nResults of the closer look you asked for:\n${JSON.stringify(closerLook)}\nYou must now decide genuine or false_positive for these; needs_check is no longer allowed.` : ''}
${instruction ? `\nThe orchestrator sent your last decisions back with this instruction: ${instruction}` : ''}`;
  const { data, model } = await ask({ role: 'triage', task: 'triage findings', system: SYSTEM, user, temperature: 0.2 });
  const decisions = new Map();
  for (const d of Array.isArray(data.decisions) ? data.decisions : []) {
    if (d && d.key) decisions.set(String(d.key), d);
  }
  return { model, decisions };
}

/** Applies decisions and computes CVSS scores. Candidates the model skipped are left as needs_check. */
export function applyDecisions(candidates, decisions, previous = new Map()) {
  return candidates.map((c) => {
    const d = decisions.get(c.key) || previous.get(c.key) || null;
    const verdict = ['genuine', 'false_positive', 'needs_check'].includes(d?.verdict) ? d.verdict : 'needs_check';
    const parsed = parseVector(d?.vector) || parseVector(c.defaultVector);
    const vector = parsed ? formatVector(parsed) : null;
    const score = parsed ? baseScore(parsed) : null;
    return {
      ...c,
      verdict,
      reason: String(d?.reason || (d ? '' : 'Not reviewed yet.')),
      check: d?.check ? String(d.check) : null,
      vector,
      vectorReason: String(d?.vector_reason || (parseVector(d?.vector) ? '' : 'Default vector for this check.')),
      score: verdict === 'genuine' ? score ?? 0 : null,
      severity: verdict === 'genuine' ? rating(score ?? 0) : null,
    };
  });
}

/** Sorts genuine findings by score, highest first. */
export function sortFindings(list) {
  return [...list].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || (b.score || 0) - (a.score || 0));
}

export function countBySeverity(findings) {
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0]));
  for (const f of findings) if (f.verdict === 'genuine') counts[f.severity] += 1;
  return counts;
}
