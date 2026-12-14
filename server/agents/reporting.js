// Reporting agent. Turns the confirmed, rated findings into a report a person can act on:
// a short summary first, then each finding in plain language with what it is, why it matters
// and what to do about it.
import { ask } from '../lib/llm.js';
import { PLAIN_STYLE, compact } from './shared.js';
import { hostingNotes } from '../lib/hosting.js';

const SYSTEM = `You are the reporting agent in a website security assessment team.
You write the final report for the person who owns the site and has to fix the issues.
They may not be a security expert, so explain each finding without jargon, and keep every fix concrete:
name the header, setting or file, and show the exact value or line to add where you can.
Every fix must be possible on the site's actual host. Use the hosting facts you are given; if the host does not allow a change,
say so plainly and give the realistic options instead of telling the owner to change a setting that does not exist.
Do not add findings, change severities or claim anything was exploited. Nothing was exploited; this was a non-intrusive check.
${PLAIN_STYLE}
Reply with JSON:
{
  "summary": "3 to 5 sentences: overall state of the site, the most important issues, and what to fix first",
  "top_actions": ["up to 3 short actions, most important first"],
  "findings": [ { "key": "F1", "title": "short plain title", "what": "what the issue is, 1 to 2 sentences",
    "why": "why it matters for this site, 1 to 2 sentences", "fix": "how to fix it, concrete, 1 to 3 sentences",
    "effort": "quick|moderate|involved" } ]
}`;

export async function write(scan, findings, instruction) {
  const user = `Website: ${scan.url}
About the site: ${compact(scan.recon_brief?.summary || '')} ${compact(scan.recon_brief?.hosting || '')}
Hosting facts: ${hostingNotes(scan.recon) || 'Not known; give fixes for common servers and hosts.'}
Checks that ran: ${(scan.checks?.groups || []).map((g) => g.name).join(', ')}
Confirmed findings (already rated, highest first):
${JSON.stringify(findings.map((f) => ({ key: f.key, title: f.title, severity: f.severity, cvss: f.score, evidence: f.evidence, triage_reason: f.reason, tool_remediation: f.remediation || undefined })))}
False alarms removed by triage: ${(scan.findings || []).filter((f) => f.verdict === 'false_positive').length}
${instruction ? `\nThe orchestrator sent your last draft back with this instruction: ${instruction}` : ''}`;
  const { data, model } = await ask({ role: 'reporting', task: 'write report', system: SYSTEM, user, temperature: 0.4 });
  const byKey = new Map((Array.isArray(data.findings) ? data.findings : []).map((f) => [String(f.key), f]));
  return {
    model,
    report: {
      summary: String(data.summary || ''),
      topActions: (Array.isArray(data.top_actions) ? data.top_actions : []).map(String).slice(0, 3),
      findings: findings.map((f) => {
        const w = byKey.get(f.key) || {};
        return { key: f.key, title: String(w.title || f.title), what: String(w.what || ''), why: String(w.why || ''), fix: String(w.fix || ''), effort: ['quick', 'moderate', 'involved'].includes(w.effort) ? w.effort : 'moderate' };
      }),
    },
  };
}
