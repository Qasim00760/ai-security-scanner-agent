// End-to-end test of the assessment: a local test website, a scripted language model and a
// stand-in for Nuclei, so it runs offline and gives the same result every time.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.NODE_ENV = 'test';
process.env.ALLOW_PRIVATE_TARGETS = '1';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-test-'));
process.env.ADMIN_PASSWORD = 'test-owner-key';
delete process.env.SUPABASE_URL;

const { app } = await import('../app.js');
const { setTestModel } = await import('../lib/llm.js');
const { setTestDns } = await import('../lib/net.js');
const { setTestRunner } = await import('../lib/runners/index.js');
const { scans } = await import('../lib/store.js');
const { advance } = await import('../pipeline.js');

// The site under test: no security headers, one cookie without flags, a version in the Server header.
let published = null;
const site = http.createServer((req, res) => {
  if (req.url === '/.well-known/ai-security-scanner-verification.txt') {
    if (!published) return res.writeHead(404).end('not found');
    return res.writeHead(200, { 'content-type': 'text/plain' }).end(`${published}\n`);
  }
  res.writeHead(200, { 'content-type': 'text/html', server: 'nginx/1.18.0', 'set-cookie': 'session=abc; Path=/' });
  res.end('<html><head><title>Test shop</title><meta name="generator" content="WordPress 6.4.2"></head><body><form><input type="password"></form></body></html>');
});

// Stand-in for Nuclei: records what it was asked to run and returns fixed results.
const calls = { prepare: 0, start: [], confirm: [] };
const NUCLEI_OUT = [
  { 'template-id': 'http-missing-security-headers', 'matcher-name': 'content-security-policy', info: { name: 'HTTP Missing Security Headers', severity: 'info', tags: ['misconfig', 'headers', 'generic'] }, 'matched-at': 'x' },
  { 'template-id': 'http-missing-security-headers', 'matcher-name': 'cross-origin-opener-policy', info: { name: 'HTTP Missing Security Headers', severity: 'info', tags: ['misconfig', 'headers'] }, 'matched-at': 'x' },
  { 'template-id': 'wordpress-detect', info: { name: 'WordPress Detect', severity: 'info', tags: ['tech', 'wordpress'] }, 'matched-at': 'x' },
  { 'template-id': 'git-config', info: { name: 'Git Config Disclosure', severity: 'medium', tags: ['exposure', 'git', 'config'], classification: { 'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' } }, 'matched-at': 'x/.git/config' },
].map((l) => JSON.stringify(l)).join('\n');
setTestRunner({
  name: 'test',
  async prepare() {
    calls.prepare += 1;
    return { version: 'v3.0.0', where: 'the test runner' };
  },
  async start(scan, args) {
    calls.start.push(args);
    return { startedAt: new Date().toISOString() };
  },
  async poll() {
    return { done: true, exitCode: 0, progress: { percent: 100 } };
  },
  async results() {
    return NUCLEI_OUT;
  },
  async confirm(scan, args) {
    calls.confirm.push(args);
    return '';
  },
  async cleanup() {},
});
setTestDns(async (name, type) => (type === 'MX' ? [{ priority: 10, exchange: 'mail.example.org' }] : []));

let triageRound = 0;
setTestModel(async ({ role, task, user }) => {
  if (task === 'plan assessment') return { objective: 'Check the verified site for known issues.', scope: 'The verified host only.', steps: [{ agent: 'reconnaissance', goal: 'Collect facts.' }], limits: ['No exploitation.'] };
  if (task === 'recon brief') return { summary: 'A small WordPress shop served by nginx with a login form on the home page.', hosting: 'Single nginx server.', technologies: [{ name: 'WordPress', version: '6.4.2', why_it_matters: 'Known issues exist for old versions.' }], worth_checking: [{ area: 'Login form', reason: 'A password field is on the home page.' }], not_worth_checking: [], notes: [] };
  if (task === 'choose checks') return { groups: [{ id: 'exposures', reason: 'WordPress sites often leave backups public.' }, { id: 'known_cves', reason: 'WordPress 6.4.2 was detected.' }, { id: 'made_up', reason: 'x' }], skipped: [], tech_tags: ['wordpress', 'notdetected'] };
  if (task === 'triage findings') {
    triageRound += 1;
    const keys = [...user.matchAll(/"key":"(F\d+)"/g)].map((m) => m[1]);
    const titles = Object.fromEntries([...user.matchAll(/"key":"(F\d+)","title":"([^"]+)"/g)].map((m) => [m[1], m[2]]));
    const closer = user.includes('Results of the closer look');
    return {
      decisions: keys.map((key) => {
        const title = titles[key] || '';
        if (/Git Config/.test(title)) return closer ? { key, verdict: 'false_positive', reason: 'The same template did not match again, so the first match was a generic page.' } : { key, verdict: 'needs_check', reason: 'Matched on what may be a catch-all page.', check: 'Run the template again.' };
        if (/cross-origin/.test(title)) return { key, verdict: 'false_positive', reason: 'Cross-origin isolation headers are optional for a site like this.' };
        if (/Referrer|Permissions|CAA|security.txt/.test(title)) return { key, verdict: 'genuine', reason: 'The header or record is absent, which is informational.', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', vector_reason: 'No direct impact.' };
        return { key, verdict: 'genuine', reason: 'The home page response confirms this directly.', vector: null };
      }),
    };
  }
  if (task.startsWith('review')) return { ok: true, issues: [] };
  if (task === 'write report') {
    const keys = [...user.matchAll(/"key":"(F\d+)"/g)].map((m) => m[1]);
    return { summary: 'The site works over plain http and is missing the main browser protections. Fix the Content-Security-Policy and cookie settings first, then add the other headers.', top_actions: ['Add a Content-Security-Policy.'], findings: keys.map((key) => ({ key, title: `Plain title ${key}`, what: 'What it is.', why: 'Why it matters.', fix: 'How to fix it.', effort: 'quick' })) };
  }
  throw new Error(`unexpected task ${role} ${task}`);
});

let api;
let base;
before(async () => {
  await new Promise((r) => site.listen(0, '127.0.0.1', r));
  api = app.listen(0);
  await new Promise((r) => api.once('listening', r));
  base = `http://127.0.0.1:${api.address().port}/api`;
});
after(() => {
  site.close();
  api.close();
});

const call = async (method, p, body) => {
  const res = await fetch(`${base}${p}`, { method, headers: { 'content-type': 'application/json', 'x-visitor': 'visitor-1' }, body: body ? JSON.stringify(body) : undefined });
  const type = res.headers.get('content-type') || '';
  return { status: res.status, body: type.includes('json') ? await res.json() : await res.arrayBuffer() };
};

let targetId;

test('a site cannot be scanned before ownership is proved', async () => {
  const siteUrl = `http://localhost:${site.address().port}`;
  const noDeclaration = await call('POST', '/targets', { url: siteUrl });
  assert.equal(noDeclaration.status, 400);
  const created = await call('POST', '/targets', { url: siteUrl, declaration: 'owner' });
  assert.equal(created.status, 201);
  targetId = created.body.id;
  assert.match(created.body.instructions.dns.value, /^ai-security-scanner-verification=/);

  const early = await call('POST', '/scans', { targetId });
  assert.equal(early.status, 403);

  const wrong = await call('POST', `/targets/${targetId}/verify`, { method: 'file' });
  assert.equal(wrong.body.result.ok, false);
  published = 'not-the-token';
  const mismatch = await call('POST', `/targets/${targetId}/verify`, { method: 'file' });
  assert.equal(mismatch.body.result.ok, false);
  const viaDns = await call('POST', `/targets/${targetId}/verify`, { method: 'dns' });
  assert.equal(viaDns.body.result.ok, false);
  assert.equal(calls.prepare, 0);

  published = created.body.instructions.file.content;
  const ok = await call('POST', `/targets/${targetId}/verify`, { method: 'file' });
  assert.equal(ok.body.result.ok, true);
  assert.equal(ok.body.target.status, 'verified');
});

test('the full assessment runs from a link to a finished report', async () => {
  const started = await call('POST', '/scans', { targetId });
  assert.equal(started.status, 201);
  let scan = started.body;
  for (let i = 0; i < 20 && scan.status === 'running'; i += 1) scan = (await call('POST', `/scans/${scan.id}/advance`)).body;
  assert.equal(scan.status, 'done', JSON.stringify(scan.events?.slice(-3)));
  assert.equal(scan.authorization.confirmed, true);

  // The scanning agent's choice was checked by code: unknown groups and undetected tech dropped.
  const groups = scan.checks.groups.map((g) => g.id);
  assert.ok(groups.includes('headers') && groups.includes('tls') && groups.includes('exposures'));
  assert.ok(!groups.includes('made_up'));
  assert.deepEqual(scan.checks.techTags, ['wordpress']);
  const args = calls.start[0];
  assert.ok(args.includes('-ni'), 'no out-of-band callbacks');
  assert.ok(args[args.indexOf('-etags') + 1].includes('intrusive'));
  assert.ok(args[args.indexOf('-tc') + 1].includes("contains(tags,'wordpress')"));

  // Triage: duplicates merged, a closer look ran, a false alarm was removed.
  const byTitle = (re) => scan.findings.find((f) => re.test(f.title));
  const csp = byTitle(/Content-Security-Policy header is missing/);
  assert.equal(csp.verdict, 'genuine');
  assert.deepEqual(csp.foundBy, ['built-in checks', 'Nuclei']);
  assert.ok(csp.score > 0 && csp.vector.startsWith('CVSS:3.1/'));
  const git = byTitle(/Git Config/);
  assert.equal(git.verdict, 'false_positive');
  assert.equal(git.closerLook.reproduced, false);
  assert.deepEqual(calls.confirm[0].slice(calls.confirm[0].indexOf('-id'), calls.confirm[0].indexOf('-id') + 2), ['-id', 'git-config']);
  assert.ok(!scan.findings.some((f) => /WordPress Detect/.test(f.title)), 'technology fingerprints are not findings');
  assert.equal(byTitle(/Referrer-Policy/).severity, 'info');
  assert.ok(byTitle(/Cookie "session"/));
  assert.ok(byTitle(/No SPF record/));

  assert.ok(scan.report.summary.length > 80);
  assert.equal(scan.report.findings.length, scan.findings.filter((f) => f.verdict === 'genuine').length);
  assert.ok(scan.counts.low + scan.counts.medium > 0);

  const pdf = await call('GET', `/scans/${scan.id}/report.pdf`);
  assert.equal(pdf.status, 200);
  assert.equal(Buffer.from(pdf.body).subarray(0, 4).toString(), '%PDF');
  if (process.env.DUMP_PDF) fs.writeFileSync(process.env.DUMP_PDF, Buffer.from(pdf.body));
  const raw = await call('GET', `/scans/${scan.id}/raw.json`);
  assert.equal(raw.body.nuclei_jsonl.length, 4);

  // Another visitor cannot read it.
  const other = await fetch(`${base}/scans/${scan.id}`, { headers: { 'x-visitor': 'someone-else' } });
  assert.equal(other.status, 404);
});

test('the scan stops when the proof is removed, before anything else runs', async () => {
  published = null;
  const before = calls.prepare;
  const started = await call('POST', '/scans', { targetId });
  const scan = (await call('POST', `/scans/${started.body.id}/advance`)).body;
  assert.equal(scan.status, 'blocked');
  assert.match(scan.error, /no longer in place/);
  assert.equal(calls.prepare, before);
  assert.ok(!scan.plan?.objective);
});

test('the orchestrator refuses target steps without confirmed authorization', async () => {
  const forged = await scans.create({ host: 'localhost', url: 'http://localhost:1/', visitor: 'visitor-1', status: 'running', step: 'prepare', events: [], reviews: {}, models: {} });
  const before = calls.prepare;
  const result = await advance(forged.id);
  assert.equal(result.status, 'blocked');
  assert.equal(calls.prepare, before);
});
