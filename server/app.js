// HTTP API for the web app. Runs as one Vercel function online and as a plain server locally.
import express from 'express';
import config, { connectionStatus } from './lib/config.js';
import { targets, scans } from './lib/store.js';
import { normalizeTarget } from './lib/net.js';
import { aiReady } from './lib/llm.js';
import { CHECK_GROUPS, DENIED_TAGS } from './lib/catalog.js';
import { newToken, instructions, verify, isVerified } from './agents/authorization.js';
import { createScan, advance, stopScan, STEP_LABELS, STEPS } from './pipeline.js';
import { reportPdf } from './lib/pdf.js';
import { log } from './lib/log.js';

export const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '50kb' }));
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

const fail = (status, message) => Object.assign(new Error(message), { status });
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function isOwner(req) {
  if (!config.adminPassword) return !config.isVercel; // On your own computer with no password, you are the owner.
  return String(req.get('x-owner-key') || '') === config.adminPassword;
}
const visitorOf = (req) => String(req.get('x-visitor') || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64) || null;
const mine = (req, row) => isOwner(req) || (row.visitor && row.visitor === visitorOf(req));
const dayAgo = () => new Date(Date.now() - 86_400_000).toISOString();

function publicTarget(t) {
  return {
    id: t.id,
    host: t.host,
    url: t.url,
    status: isVerified(t) ? 'verified' : t.status === 'verified' ? 'expired' : t.status,
    verifiedAt: t.verified_at,
    verifiedVia: t.verified_via,
    createdAt: t.created_at,
    declaredBy: t.declared_by,
    instructions: instructions(t),
    attempts: (t.attempts || []).slice(-8).reverse(),
  };
}

function publicScan(s, { full = true, owner = false } = {}) {
  const out = { ...s };
  delete out.visitor;
  delete out.lease_until;
  delete out.raw;
  delete out.candidates;
  out.stepLabel = STEP_LABELS[s.step];
  out.canManage = owner;
  if (!full) return out;
  out.rawSize = s.raw?.nuclei ? s.raw.nuclei.split('\n').filter(Boolean).length : 0;
  return out;
}

async function loadScan(req, { allowFeatured = true } = {}) {
  const scan = await scans.get(req.params.id);
  if (!scan) throw fail(404, 'This assessment does not exist.');
  if (mine(req, scan)) return scan;
  if (allowFeatured && scan.featured && scan.status === 'done') return scan;
  throw fail(404, 'This assessment does not exist.');
}

/* ---------- App info ---------- */

app.get('/api/status', (req, res) => {
  res.json({
    owner: isOwner(req),
    passwordSet: Boolean(config.adminPassword),
    ready: aiReady(),
    connections: connectionStatus(),
    steps: STEPS.map((id) => ({ id, label: STEP_LABELS[id] })),
    checkGroups: CHECK_GROUPS.map(({ id, name, why, always }) => ({ id, name, why, always: Boolean(always) })),
    deniedTags: DENIED_TAGS,
    limits: { scansPerVisitorPerDay: config.limits.scansPerVisitorPerDay, rateLimit: config.scanner.rateLimit, maxMinutes: config.scanner.maxMinutes, verificationDays: config.limits.verificationDays },
  });
});

app.post('/api/owner/check', (req, res) => {
  res.json({ owner: isOwner(req) });
});

/* ---------- Targets and authorization ---------- */

app.post(
  '/api/targets',
  wrap(async (req, res) => {
    const visitor = visitorOf(req);
    if (!visitor && !isOwner(req)) throw fail(400, 'Missing visitor id.');
    const { url, declaration } = req.body || {};
    if (!['owner', 'permission'].includes(declaration)) throw fail(400, 'Confirm that you own this website or have written permission to test it.');
    let parsed;
    try {
      parsed = normalizeTarget(url);
    } catch (err) {
      throw fail(400, err.message);
    }
    // Reuse an earlier request for the same site, so the token the person already published still works.
    const existing = (await targets.list(visitor ? { visitor } : {})).find((t) => t.host === parsed.host && t.url === parsed.url);
    if (existing) return res.json(publicTarget(existing));
    const target = await targets.create({ host: parsed.host, url: parsed.url, visitor, declared_by: declaration, token: newToken(), status: 'pending', attempts: [] });
    res.status(201).json(publicTarget(target));
  }),
);

app.get(
  '/api/targets',
  wrap(async (req, res) => {
    const visitor = visitorOf(req);
    const rows = isOwner(req) ? await targets.list() : visitor ? await targets.list({ visitor }) : [];
    res.json(rows.map(publicTarget));
  }),
);

app.get(
  '/api/targets/:id',
  wrap(async (req, res) => {
    const t = await targets.get(req.params.id);
    if (!t || !mine(req, t)) throw fail(404, 'This site request does not exist.');
    res.json(publicTarget(t));
  }),
);

app.post(
  '/api/targets/:id/verify',
  wrap(async (req, res) => {
    const t = await targets.get(req.params.id);
    if (!t || !mine(req, t)) throw fail(404, 'This site request does not exist.');
    const method = req.body?.method === 'dns' ? 'dns' : 'file';
    const hourAgo = new Date(Date.now() - 3_600_000).toISOString();
    if ((t.attempts || []).filter((a) => a.at > hourAgo).length >= config.limits.verifyAttemptsPerHour && !isOwner(req)) {
      throw fail(429, 'Too many checks for this site in the last hour. Wait a little and try again.');
    }
    const result = await verify(t, method);
    const patch = { attempts: [...(t.attempts || []), { ...result, purpose: 'verify' }].slice(-30) };
    if (result.ok) Object.assign(patch, { status: 'verified', verified_at: result.at, verified_via: method });
    const updated = await targets.update(t.id, patch);
    res.json({ result, target: publicTarget(updated) });
  }),
);

app.delete(
  '/api/targets/:id',
  wrap(async (req, res) => {
    const t = await targets.get(req.params.id);
    if (!t || !mine(req, t)) throw fail(404, 'This site request does not exist.');
    await targets.remove(t.id);
    res.json({ ok: true });
  }),
);

/* ---------- Scans ---------- */

app.post(
  '/api/scans',
  wrap(async (req, res) => {
    const owner = isOwner(req);
    const visitor = visitorOf(req);
    const t = await targets.get(String(req.body?.targetId || ''));
    if (!t || !mine(req, t)) throw fail(404, 'This site request does not exist.');
    if (!isVerified(t)) throw fail(403, 'Verify that you own this site before starting an assessment.');
    if (!aiReady()) throw fail(503, 'No language model is connected. Add GEMINI_API_KEY or GROQ_API_KEY.');
    if (!owner) {
      if ((await scans.countSince({ visitor }, dayAgo())) >= config.limits.scansPerVisitorPerDay) throw fail(429, `This demo allows ${config.limits.scansPerVisitorPerDay} assessments a day per visitor. Try again tomorrow.`);
      if ((await scans.countSince({}, dayAgo())) >= config.limits.scansPerDay) throw fail(429, 'The daily limit for this demo has been reached. Try again tomorrow.');
    }
    const running = (await scans.list({ host: t.host, status: 'running' })).length;
    if (running) throw fail(409, 'An assessment of this site is already running.');
    const scan = await createScan(t, visitor);
    res.status(201).json(publicScan(scan, { owner }));
  }),
);

app.get(
  '/api/scans',
  wrap(async (req, res) => {
    const owner = isOwner(req);
    const visitor = visitorOf(req);
    const rows = owner ? await scans.list() : visitor ? await scans.list({ visitor }) : [];
    res.json(rows.map((s) => publicScan(s, { full: false, owner })));
  }),
);

app.get(
  '/api/samples',
  wrap(async (req, res) => {
    const rows = await scans.list({ featured: true, status: 'done' }, { limit: 6 });
    res.json(rows.map((s) => publicScan(s, { full: false })));
  }),
);

app.get(
  '/api/scans/:id',
  wrap(async (req, res) => {
    const scan = await loadScan(req);
    res.json(publicScan(scan, { owner: mine(req, scan) }));
  }),
);

app.post(
  '/api/scans/:id/advance',
  wrap(async (req, res) => {
    const scan = await loadScan(req, { allowFeatured: false });
    const next = scan.status === 'running' ? await advance(scan.id) : scan;
    res.json(publicScan(next, { owner: true }));
  }),
);

app.post(
  '/api/scans/:id/stop',
  wrap(async (req, res) => {
    const scan = await loadScan(req, { allowFeatured: false });
    if (scan.status !== 'running') throw fail(409, 'This assessment is not running.');
    res.json(publicScan(await stopScan(scan), { owner: true }));
  }),
);

app.post(
  '/api/scans/:id/feature',
  wrap(async (req, res) => {
    if (!isOwner(req)) throw fail(403, 'Only the owner of this app can choose sample reports.');
    const scan = await loadScan(req, { allowFeatured: false });
    if (scan.status !== 'done') throw fail(409, 'Only finished assessments can be shown as samples.');
    res.json(publicScan(await scans.update(scan.id, { featured: Boolean(req.body?.featured) }), { owner: true }));
  }),
);

app.delete(
  '/api/scans/:id',
  wrap(async (req, res) => {
    const scan = await loadScan(req, { allowFeatured: false });
    if (scan.status === 'running') await stopScan(scan);
    await scans.remove(scan.id);
    res.json({ ok: true });
  }),
);

app.get(
  '/api/scans/:id/report.pdf',
  wrap(async (req, res) => {
    const scan = await loadScan(req);
    if (scan.status !== 'done') throw fail(409, 'The report is not ready yet.');
    res.set('Content-Type', 'application/pdf');
    res.set('Content-Disposition', `attachment; filename="security-report-${scan.host}-${scan.created_at.slice(0, 10)}.pdf"`);
    reportPdf(scan).pipe(res);
  }),
);

app.get(
  '/api/scans/:id/raw.json',
  wrap(async (req, res) => {
    const scan = await loadScan(req);
    res.set('Content-Disposition', `attachment; filename="raw-results-${scan.host}-${scan.created_at.slice(0, 10)}.json"`);
    res.json({
      host: scan.host,
      url: scan.url,
      created_at: scan.created_at,
      authorization: scan.authorization,
      scanner: { command: scan.scan_job?.command, version: scan.scan_job?.version, where: scan.scan_job?.where, exitCode: scan.scan_job?.exitCode },
      reconnaissance: scan.recon,
      built_in_checks: scan.raw?.baseline || [],
      nuclei_jsonl: (scan.raw?.nuclei || '').split('\n').filter(Boolean).map((l) => {
        try {
          return JSON.parse(l);
        } catch {
          return l;
        }
      }),
      closer_look_jsonl: (scan.raw?.confirm || '').split('\n').filter(Boolean),
      triage: scan.findings,
    });
  }),
);

/* ---------- Errors ---------- */

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || (err.type === 'entity.parse.failed' ? 400 : 500);
  if (status >= 500) log.error(err);
  res.status(status).json({ error: status >= 500 ? `Something went wrong on the server: ${err.message}` : err.message });
});
