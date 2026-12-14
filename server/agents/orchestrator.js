// Orchestrator agent. Holds control of the whole assessment: it will not start anything until
// authorization is confirmed, it plans the work, it decides which agent runs next, and after
// every agent it checks the result itself and sends weak or incomplete work back to the agent
// responsible. It runs on the strongest model in the chain.
import { ask } from '../lib/llm.js';
import { PLAIN_STYLE, SAFETY_RULES, compact } from './shared.js';
import { hostingNotes } from '../lib/hosting.js';

const PLAN_SYSTEM = `You are the orchestrator of a website security assessment carried out by a team of agents:
reconnaissance, vulnerability scanning, analysis and triage, and reporting.
${SAFETY_RULES}
Ownership of the site has been verified. Write the assessment plan.
${PLAIN_STYLE}
Reply with JSON:
{
  "objective": "one sentence",
  "scope": "exactly what is in scope (the verified host only) and what is not",
  "steps": [{"agent": "reconnaissance|scanning|triage|reporting", "goal": "one sentence"}],
  "limits": ["the safety limits this assessment keeps"]
}`;

export async function plan(scan) {
  const user = `Verified site: ${scan.url}
Verified by: ${scan.auth_proof?.method === 'dns' ? 'DNS TXT record' : 'verification file on the site'} at ${scan.auth_proof?.at}
Request rate limit: ${scan.settings?.rateLimit} requests per second.`;
  const { data, model } = await ask({ role: 'orchestrator', task: 'plan assessment', system: PLAN_SYSTEM, user });
  return {
    model,
    plan: {
      objective: String(data.objective || ''),
      scope: String(data.scope || ''),
      steps: (Array.isArray(data.steps) ? data.steps : []).slice(0, 8).map((s) => ({ agent: String(s.agent || ''), goal: String(s.goal || '') })),
      limits: (Array.isArray(data.limits) ? data.limits : []).map(String).slice(0, 8),
    },
  };
}

/* ---------- Reviews ---------- */

const JARGON = /\b(robust|seamless(ly)?|cutting-edge|leverage|comprehensive|revolutioni[sz]e|delve|utili[sz]e)\b/i;

/** Checks that do not need a model. Each returns a list of problems. */
export const ruleChecks = {
  recon(scan) {
    const b = scan.recon_brief || {};
    const issues = [];
    if (!b.summary || b.summary.length < 40) issues.push('The summary is missing or too short.');
    if (!Array.isArray(b.worth_checking) || !b.worth_checking.length) issues.push('No areas are marked as worth checking.');
    const detected = (scan.recon?.technologies || []).length;
    if (detected && !(b.technologies || []).length) issues.push(`Wappalyzer detected ${detected} technologies but the brief lists none.`);
    return issues;
  },
  scanning(scan) {
    const issues = [];
    const groups = scan.checks?.groups || [];
    if (!groups.some((g) => g.id === 'headers') || !groups.some((g) => g.id === 'tls')) issues.push('Header and TLS checks must always run.');
    if (groups.some((g) => !g.reason || g.reason.length < 10)) issues.push('Every chosen group needs a reason tied to the reconnaissance brief.');
    return issues;
  },
  triage(scan) {
    const issues = [];
    const list = scan.findings || [];
    const open = list.filter((f) => f.verdict === 'needs_check');
    if (open.length) issues.push(`${open.length} candidates still have no decision (${open.map((f) => f.key).join(', ')}).`);
    const genuine = list.filter((f) => f.verdict === 'genuine');
    const noVector = genuine.filter((f) => !f.vector);
    if (noVector.length) issues.push(`Genuine findings without a CVSS vector: ${noVector.map((f) => f.key).join(', ')}.`);
    const noReason = list.filter((f) => f.verdict !== 'needs_check' && (!f.reason || f.reason.length < 15));
    if (noReason.length) issues.push(`Decisions without a real reason: ${noReason.map((f) => f.key).join(', ')}.`);
    return issues;
  },
  reporting(scan) {
    const r = scan.report || {};
    const issues = [];
    if (!r.summary || r.summary.length < 80) issues.push('The summary at the top is missing or too short.');
    const incomplete = (r.findings || []).filter((f) => !f.what || !f.why || !f.fix);
    if (incomplete.length) issues.push(`These findings are missing what, why or how to fix: ${incomplete.map((f) => f.key).join(', ')}.`);
    const text = [r.summary, ...(r.findings || []).flatMap((f) => [f.what, f.why, f.fix])].join(' ');
    if (JARGON.test(text)) issues.push(`Replace filler words such as "${text.match(JARGON)[0]}" with plain language.`);
    return issues;
  },
};

const REVIEW_SYSTEM = `You are the orchestrator of a website security assessment. An agent on your team has finished its part.
Check its work before the assessment moves on. Send it back only for a real problem that would make the final report
wrong, misleading or hard to act on: facts not supported by the data, a fix the site's host does not allow, a genuine issue dismissed without reason,
a false alarm kept, a rating clearly too high or too low, or text a non-expert could not follow.
Do not send work back for style preferences. Never ask for a genuine issue to be dismissed because it is hard to fix or
the host limits the fix; that belongs in the report's fix advice, not in triage.
Reply with JSON: { "ok": true|false, "issues": ["specific problem"], "instruction": "what the agent must change, if not ok" }`;

const REVIEW_INPUT = {
  recon: (scan) => ({ raw_facts: scan.recon, brief: scan.recon_brief }),
  triage: (scan) => ({
    site: scan.recon_brief?.summary,
    decisions: (scan.findings || []).map((f) => ({ key: f.key, title: f.title, evidence: f.evidence, verdict: f.verdict, reason: f.reason, vector: f.vector, score: f.score, severity: f.severity })),
  }),
  reporting: (scan) => ({ hosting: hostingNotes(scan.recon) || 'unknown', findings: (scan.findings || []).filter((f) => f.verdict === 'genuine').map((f) => ({ key: f.key, severity: f.severity, evidence: f.evidence })), report: scan.report }),
};

/**
 * Reviews one agent's output. Rule checks run first; the model review only runs when the rules pass
 * and the stage has a model review.
 */
export async function review(stage, scan) {
  const issues = ruleChecks[stage] ? ruleChecks[stage](scan) : [];
  if (issues.length) return { ok: false, issues, instruction: issues.join(' '), by: 'rules' };
  if (!REVIEW_INPUT[stage]) return { ok: true, issues: [], by: 'rules' };
  const user = `Stage: ${stage}\nWork to check:\n${compact(REVIEW_INPUT[stage](scan), { maxString: 500, maxItems: 60 })}`;
  const { data, model } = await ask({ role: 'orchestrator', task: `review ${stage}`, system: REVIEW_SYSTEM, user, temperature: 0.1 });
  const ok = data.ok !== false;
  return {
    ok,
    issues: (Array.isArray(data.issues) ? data.issues : []).map(String).slice(0, 6),
    instruction: ok ? '' : String(data.instruction || (data.issues || []).join(' ')),
    by: model,
  };
}
