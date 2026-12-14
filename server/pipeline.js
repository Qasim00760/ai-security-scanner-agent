// The assessment, one step at a time. A serverless function has to answer within its time
// limit, so the browser (or the scheduled tick) calls advance() and each call runs at most one
// step. The orchestrator's rules live here: nothing that touches the target runs unless
// authorization is confirmed, and every agent's work is reviewed before the next agent starts.
import config from './lib/config.js';
import { scans, targets } from './lib/store.js';
import { runner } from './lib/runners/index.js';
import { nucleiArgs, nucleiConfirmArgs } from './lib/catalog.js';
import { fetchPage } from './lib/net.js';
import { log } from './lib/log.js';
import { verify, isVerified } from './agents/authorization.js';
import * as orchestrator from './agents/orchestrator.js';
import * as recon from './agents/recon.js';
import * as scanning from './agents/scanning.js';
import * as triage from './agents/triage.js';
import * as reporting from './agents/reporting.js';

export const STEPS = ['authorize', 'plan', 'recon', 'select', 'prepare', 'scan', 'triage', 'closer_look', 'report', 'done'];
export const STEP_LABELS = {
  authorize: 'Confirming authorization',
  plan: 'Planning the assessment',
  recon: 'Reconnaissance',
  select: 'Choosing checks',
  prepare: 'Starting the scanner',
  scan: 'Scanning',
  triage: 'Analysis and triage',
  closer_look: 'Taking a closer look',
  report: 'Writing the report',
  done: 'Finished',
};
// Steps that send requests to the target. The orchestrator never lets these run unconfirmed.
const TOUCHES_TARGET = new Set(['recon', 'prepare', 'scan', 'closer_look']);
const MAX_RAW = 2_000_000;

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const event = (agent, text, kind = 'info') => ({ at: new Date().toISOString(), agent, text, kind });

function withEvents(scan, ...events) {
  return [...(scan.events || []), ...events].slice(-200);
}

/** Creates a scan for a verified target. */
export async function createScan(target, visitor) {
  return scans.create({
    target_id: target.id,
    host: target.host,
    url: target.url,
    visitor,
    status: 'running',
    step: 'authorize',
    reviews: {},
    models: {},
    events: [event('orchestrator', `Assessment requested for ${target.host}. Checking authorization before anything else runs.`)],
    plan: { settings: { rateLimit: config.scanner.rateLimit } },
  });
}

/* ---------- Steps ---------- */

const steps = {
  async authorize(scan) {
    const target = scan.target_id ? await targets.get(scan.target_id) : null;
    if (!target || !isVerified(target)) {
      return { status: 'blocked', error: 'Ownership of this site has not been confirmed, so the assessment stopped before contacting it.', events: withEvents(scan, event('authorization', 'No confirmed proof of ownership. Assessment stopped.', 'stop')) };
    }
    // The proof must still be in place right now, not only when it was first checked.
    const check = await verify(target, target.verified_via);
    await targets.update(target.id, { attempts: [...(target.attempts || []), { ...check, purpose: 'scan start' }].slice(-30) });
    if (!check.ok) {
      await targets.update(target.id, { status: 'pending', verified_at: null });
      return {
        status: 'blocked',
        error: `The proof of ownership is no longer in place: ${check.detail} Publish it again and verify the site to run a new assessment.`,
        events: withEvents(scan, event('authorization', `Re-check failed: ${check.detail}`, 'stop'), event('orchestrator', 'Authorization not confirmed. No other agent was started.', 'stop')),
      };
    }
    return {
      step: 'plan',
      auth_proof: { confirmed: true, method: check.method, at: check.at, detail: check.detail },
      events: withEvents(scan, event('authorization', `Confirmed again just now: ${check.detail}`, 'ok'), event('orchestrator', 'Authorization confirmed. Planning the assessment.')),
    };
  },

  async plan(scan) {
    const { plan, model } = await orchestrator.plan({ ...scan, settings: scan.plan?.settings });
    return {
      step: 'recon',
      plan: { ...plan, settings: scan.plan?.settings },
      models: { ...scan.models, orchestrator: model },
      events: withEvents(scan, event('orchestrator', `Plan ready: ${plan.objective}`), event('orchestrator', 'Starting the reconnaissance agent.')),
    };
  },

  async recon(scan) {
    const raw = scan.recon || (await recon.gather(scan));
    const instruction = scan.reviews?.recon?.instruction || '';
    const { brief, model } = await recon.brief({ ...scan, recon: raw }, raw, instruction);
    const next = { ...scan, recon: raw, recon_brief: brief };
    const events = [];
    if (!scan.recon) {
      events.push(event('reconnaissance', `Collected DNS, headers, TLS and technology data. ${raw.technologies.length} technologies detected${raw.https.status ? `, home page answered ${raw.https.status}` : ''}.`));
    }
    events.push(event('reconnaissance', `Passed on ${plural(brief.worth_checking.length, 'area')} worth checking and set aside ${brief.not_worth_checking.length}.`));
    const verdict = await orchestrator.review('recon', next);
    const rounds = (scan.reviews?.recon?.rounds || 0) + 1;
    const patch = { recon: raw, recon_brief: brief, models: { ...scan.models, reconnaissance: model } };
    if (!verdict.ok && rounds <= config.limits.reviewRounds) {
      return { ...patch, reviews: { ...scan.reviews, recon: { rounds, instruction: verdict.instruction, issues: verdict.issues } }, events: withEvents(scan, ...events, event('orchestrator', `Sent the reconnaissance brief back: ${verdict.instruction}`, 'sendback')) };
    }
    return { ...patch, step: 'select', reviews: { ...scan.reviews, recon: { rounds, accepted: true, issues: verdict.issues } }, events: withEvents(scan, ...events, event('orchestrator', 'Reconnaissance brief accepted. Starting the scanning agent.', 'ok')) };
  },

  async select(scan) {
    const instruction = scan.reviews?.scanning?.instruction || '';
    const { checks, model } = await scanning.choose(scan, instruction);
    const verdict = await orchestrator.review('scanning', { ...scan, checks });
    const rounds = (scan.reviews?.scanning?.rounds || 0) + 1;
    const events = [event('scanning', `Chose ${checks.groups.length} check groups: ${checks.groups.map((g) => g.name).join(', ')}. Skipped ${checks.skipped.length}.`)];
    if (!verdict.ok && rounds <= config.limits.reviewRounds) {
      return { checks, models: { ...scan.models, scanning: model }, reviews: { ...scan.reviews, scanning: { rounds, instruction: verdict.instruction } }, events: withEvents(scan, ...events, event('orchestrator', `Sent the check selection back: ${verdict.instruction}`, 'sendback')) };
    }
    return { checks, step: 'prepare', models: { ...scan.models, scanning: model }, reviews: { ...scan.reviews, scanning: { rounds, accepted: true } }, events: withEvents(scan, ...events, event('orchestrator', 'Check selection accepted.', 'ok')) };
  },

  async prepare(scan) {
    const run = runner();
    // After a failed start, wait a little before the next try instead of retrying at once.
    if (scan.scan_job?.retryAt && scan.scan_job.retryAt > new Date().toISOString()) return {};
    const attempts = (scan.scan_job?.attempts || 0) + 1;
    try {
      const info = await run.prepare(scan);
      const args = nucleiArgs({ url: scan.url, groups: scan.checks.groups.map((g) => g.id), techTags: scan.checks.techTags, outFile: 'out.jsonl', statsFile: 'stats.log', rateLimit: config.scanner.rateLimit, userAgent: config.scanner.userAgent });
      const job = await run.start(scan, args);
      return {
        step: 'scan',
        scan_job: { ...info, ...job, attempts, runner: run.name, args, command: ['nuclei', ...args].join(' ') },
        events: withEvents(scan, event('scanning', `Nuclei ${info.version.replace(/^version:?\s*/i, '')} started in ${info.where}, limited to ${scan.host} at ${config.scanner.rateLimit} requests per second.`)),
      };
    } catch (err) {
      if (attempts < 3) return { scan_job: { attempts, lastError: err.message, retryAt: new Date(Date.now() + 30_000).toISOString() }, events: withEvents(scan, event('scanning', `Could not start Nuclei (try ${attempts} of 3): ${err.message}`, 'warn')) };
      // The orchestrator decides: the built-in checks still run, and the report says plainly what did not.
      return {
        step: 'triage',
        scan_job: { attempts, failed: true, lastError: err.message },
        raw: { nuclei: '', baseline: scanning.baselineChecks(scan) },
        events: withEvents(scan, event('orchestrator', `Nuclei could not run (${err.message}). Continuing with the built-in checks only; the report will say so.`, 'warn')),
      };
    }
  },

  async scan(scan) {
    const run = runner();
    const job = scan.scan_job || {};
    const state = await run.poll(scan);
    const minutes = (Date.now() - new Date(job.startedAt).getTime()) / 60_000;
    if (!state.done && minutes < config.scanner.maxMinutes) {
      return { scan_job: { ...job, progress: state.progress || job.progress || null, checkedAt: new Date().toISOString() } };
    }
    const text = await run.results(scan);
    const lines = text.split('\n').filter(Boolean).length;
    const timedOut = !state.done;
    const progress = state.progress || job.progress || null;
    // The orchestrator checks the scan itself: zero results means nothing only if the requests got through.
    const failedShare = progress && progress.requests ? progress.errors / progress.requests : 0;
    const unreachable = !lines && (state.exitCode !== 0 || failedShare > 0.5);
    if (unreachable && (job.reruns || 0) < 1) {
      const args = job.args || [];
      const restarted = await run.start(scan, args);
      return {
        scan_job: { ...job, ...restarted, reruns: (job.reruns || 0) + 1, progress: null, lastLog: state.log },
        events: withEvents(scan, event('orchestrator', `Nuclei finished without reaching the site (${progress ? `${progress.errors} of ${progress.requests} requests failed` : `exit code ${state.exitCode}`}). Running it once more.`, 'sendback')),
      };
    }
    return {
      step: 'triage',
      scan_job: { ...job, progress, finishedAt: new Date().toISOString(), exitCode: state.exitCode, timedOut, unreachable, lastLog: state.log },
      raw: { nuclei: text.slice(0, MAX_RAW), baseline: scanning.baselineChecks(scan) },
      events: withEvents(
        scan,
        event('scanning', `${timedOut ? `Scan stopped at the ${config.scanner.maxMinutes} minute limit` : 'Scan finished'}: Nuclei sent ${progress?.requests ?? 'an unknown number of'} requests${progress?.errors ? ` (${progress.errors} failed)` : ''} and reported ${plural(lines, 'result')}.`),
        ...(unreachable ? [event('orchestrator', 'Nuclei still could not reach the site, so the report will rely on the built-in checks and say so.', 'warn')] : []),
        event('orchestrator', 'Scan results collected. Starting the analysis and triage agent.'),
      ),
    };
  },

  async triage(scan) {
    const { candidates, technologies } = triage.buildCandidates(scan);
    const instruction = scan.reviews?.triage?.instruction || '';
    let findings = [];
    let model = scan.models?.triage;
    if (candidates.length) {
      const res = await triage.review(scan, candidates, { instruction });
      model = res.model;
      findings = triage.applyDecisions(candidates, res.decisions);
    }
    const open = findings.filter((f) => f.verdict === 'needs_check');
    const summary = `Reviewed ${candidates.length} results: ${findings.filter((f) => f.verdict === 'genuine').length} genuine, ${findings.filter((f) => f.verdict === 'false_positive').length} false alarms, ${open.length} need a closer look.`;
    const base = { candidates, findings, technologies, models: { ...scan.models, triage: model } };
    if (open.length) {
      return { ...base, step: 'closer_look', events: withEvents(scan, event('triage', summary), event('triage', `Taking a closer look at ${open.map((f) => f.key).join(', ')} before deciding.`)) };
    }
    return reviewTriage(scan, base, [event('triage', summary)]);
  },

  async closer_look(scan) {
    const open = scan.findings.filter((f) => f.verdict === 'needs_check');
    const results = [];
    // Built-in checks: request the page again and see whether the problem is still there.
    if (open.some((f) => f.source === 'baseline')) {
      const again = await fetchPage(scan.url, { host: scan.host, maxBytes: 1_500_000 }).catch((err) => ({ error: err.message }));
      const fresh = again.headers
        ? scanning.baselineChecks({ ...scan, recon: { ...scan.recon, https: { ...scan.recon.https, headers: again.headers, cookies: scan.recon.https.cookies } } })
        : null;
      for (const f of open.filter((x) => x.source === 'baseline')) {
        results.push({ key: f.key, method: 'requested the home page again', still_present: fresh ? fresh.some((b) => b.checkId === f.checkId) : null, note: again.error || null });
      }
    }
    // Nuclei results: run only those templates once more.
    const nucleiOpen = open.filter((f) => f.source === 'nuclei' && f.templateId);
    let confirmText = '';
    if (nucleiOpen.length && !scan.scan_job?.failed) {
      try {
        confirmText = await runner().confirm(scan, nucleiConfirmArgs({ url: scan.url, templateIds: nucleiOpen.map((f) => f.templateId), outFile: 'confirm.jsonl', rateLimit: config.scanner.rateLimit, userAgent: config.scanner.userAgent }));
      } catch (err) {
        confirmText = '';
        log.warn('confirm run failed', err.message);
      }
      const seen = new Set(triage.parseJsonl(confirmText).map((l) => l['template-id']));
      for (const f of nucleiOpen) results.push({ key: f.key, method: 'ran the same Nuclei template again', reproduced: seen.has(f.templateId) });
    }
    const res = await triage.review(scan, open, { closerLook: results });
    const previous = new Map(scan.findings.map((f) => [f.key, { verdict: f.verdict, reason: f.reason, vector: f.vector, vector_reason: f.vectorReason }]));
    let findings = triage.applyDecisions(scan.candidates, new Map([...previous, ...res.decisions]));
    const closer = new Map(results.map((r) => [r.key, r]));
    findings = findings.map((f) => {
      const look = closer.get(f.key);
      const withLook = look ? { ...f, closerLook: look } : f;
      // Still undecided after a closer look: kept out of the findings and listed as unconfirmed.
      return withLook.verdict === 'needs_check' ? { ...withLook, verdict: 'unconfirmed', reason: withLook.reason || 'Could not be confirmed after a closer look.' } : withLook;
    });
    const raw = { ...scan.raw, confirm: confirmText.slice(0, 200_000) };
    const summary = `Closer look done for ${open.length}: ${open.map((o) => `${o.key} ${findings.find((f) => f.key === o.key).verdict.replace('_', ' ')}`).join(', ')}.`;
    return reviewTriage(scan, { findings, raw }, [event('triage', summary)]);
  },

  async report(scan) {
    const genuine = triage.sortFindings((scan.findings || []).filter((f) => f.verdict === 'genuine'));
    const instruction = scan.reviews?.reporting?.instruction || '';
    const { report, model } = await reporting.write(scan, genuine, instruction);
    const verdict = await orchestrator.review('reporting', { ...scan, report });
    const rounds = (scan.reviews?.reporting?.rounds || 0) + 1;
    const events = [event('reporting', `Wrote the report: summary and ${report.findings.length} findings in plain language.`)];
    if (!verdict.ok && rounds <= config.limits.reviewRounds) {
      return { report, models: { ...scan.models, reporting: model }, reviews: { ...scan.reviews, reporting: { rounds, instruction: verdict.instruction } }, events: withEvents(scan, ...events, event('orchestrator', `Sent the report back: ${verdict.instruction}`, 'sendback')) };
    }
    const counts = triage.countBySeverity(scan.findings || []);
    await runner().cleanup(scan).catch(() => {});
    return {
      report,
      step: 'done',
      status: 'done',
      counts,
      summary: report.summary,
      models: { ...scan.models, reporting: model },
      reviews: { ...scan.reviews, reporting: { rounds, accepted: true } },
      events: withEvents(scan, ...events, event('orchestrator', 'Report accepted. Assessment complete.', 'ok')),
    };
  },
};

async function reviewTriage(scan, patch, events) {
  const next = { ...scan, ...patch };
  const verdict = await orchestrator.review('triage', next);
  const rounds = (scan.reviews?.triage?.rounds || 0) + 1;
  if (!verdict.ok && rounds <= config.limits.reviewRounds) {
    return { ...patch, step: 'triage', reviews: { ...scan.reviews, triage: { rounds, instruction: verdict.instruction } }, events: withEvents(scan, ...events, event('orchestrator', `Sent the triage back: ${verdict.instruction}`, 'sendback')) };
  }
  return { ...patch, step: 'report', reviews: { ...scan.reviews, triage: { rounds, accepted: true, issues: verdict.issues } }, events: withEvents(scan, ...events, event('orchestrator', 'Triage accepted. Starting the reporting agent.', 'ok')) };
}

/* ---------- Driver ---------- */

/**
 * Runs the next step of a scan if no other request is already running one.
 * Returns the scan as it stands afterwards.
 */
export async function advance(id) {
  const leased = await scans.lease(id);
  if (!leased) return scans.get(id);
  let scan = await scans.get(id);
  try {
    if (!scan || scan.status !== 'running') return scan;
    // The orchestrator's gate: no agent that contacts the target runs without confirmed authorization.
    if (TOUCHES_TARGET.has(scan.step) && !scan.auth_proof?.confirmed) {
      return await scans.update(id, { status: 'blocked', error: 'Authorization was not confirmed, so the assessment was stopped.', events: withEvents(scan, event('orchestrator', 'Refused to continue without confirmed authorization.', 'stop')) });
    }
    const patch = await steps[scan.step](scan);
    scan = await scans.update(id, { ...patch, error: patch.error ?? null, failures: 0 });
    return scan;
  } catch (err) {
    log.error(`scan ${id} step ${scan?.step}`, err);
    const failures = (scan.failures || 0) + 1;
    const waiting = err.rateLimited;
    const patch = { failures: waiting ? scan.failures || 0 : failures, error: err.message, events: withEvents(scan, event('orchestrator', waiting ? `The language model is busy (${err.message}). Waiting before trying again.` : `${STEP_LABELS[scan.step]} failed (try ${failures} of 3): ${err.message}`, 'warn')) };
    if (!waiting && failures >= 3) {
      patch.status = 'failed';
      await runner().cleanup(scan).catch(() => {});
    }
    return scans.update(id, patch);
  } finally {
    await scans.release(id).catch(() => {});
  }
}

export async function stopScan(scan) {
  await runner().cleanup(scan).catch(() => {});
  return scans.update(scan.id, { status: 'stopped', events: withEvents(scan, event('orchestrator', 'Stopped by the user.', 'stop')) });
}
