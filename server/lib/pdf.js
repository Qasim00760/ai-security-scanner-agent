// Builds the downloadable PDF version of a finished report.
import PDFDocument from 'pdfkit';
import { sortFindings } from '../agents/triage.js';

const COLORS = { critical: '#7f1d1d', high: '#c2410c', medium: '#b45309', low: '#1d4ed8', info: '#475569' };
const INK = '#0f172a';
const MUTED = '#475569';
const LINE = '#cbd5e1';
// The standard PDF fonts only cover Western European characters.
const t = (s) => String(s ?? '').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/[–—]/g, '-').replace(/[^\x09\x0a\x0d\x20-\x7e\xa0-\xff]/g, '');
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

export function reportPdf(scan) {
  const doc = new PDFDocument({ size: 'A4', margins: { top: 56, bottom: 56, left: 56, right: 56 }, info: { Title: `Security report: ${scan.host}`, Author: 'AI Security Scanner Agent' } });
  const width = doc.page.width - 112;
  const report = scan.report || {};
  const genuine = sortFindings((scan.findings || []).filter((f) => f.verdict === 'genuine'));
  const written = new Map((report.findings || []).map((f) => [f.key, f]));

  const heading = (text, size = 13) => {
    doc.moveDown(0.8).font('Helvetica-Bold').fontSize(size).fillColor(INK).text(t(text));
    doc.moveDown(0.3);
  };
  const para = (text, opts = {}) => doc.font('Helvetica').fontSize(10).fillColor(opts.color || INK).text(t(text), { lineGap: 2, ...opts });
  const rule = () => {
    doc.moveDown(0.6);
    doc.moveTo(56, doc.y).lineTo(56 + width, doc.y).strokeColor(LINE).lineWidth(0.6).stroke();
    doc.moveDown(0.6);
  };

  // Title block
  doc.rect(0, 0, doc.page.width, 120).fill(INK);
  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(20).text('Website security report', 56, 40);
  doc.font('Helvetica').fontSize(11).fillColor('#cbd5e1').text(t(`${scan.url}   |   ${new Date(scan.updated_at || Date.now()).toUTCString().slice(5, 22)} UTC`), 56, 72);
  doc.fontSize(9).text('Non-intrusive assessment of a site whose ownership was verified. Nothing was exploited or changed.', 56, 90);
  doc.y = 150;
  doc.x = 56;

  // Counts
  const counts = scan.counts || {};
  const boxW = width / 5;
  ['critical', 'high', 'medium', 'low', 'info'].forEach((s, i) => {
    const x = 56 + i * boxW;
    doc.rect(x + 2, 150, boxW - 4, 48).fill('#f1f5f9');
    doc.fillColor(COLORS[s]).font('Helvetica-Bold').fontSize(18).text(String(counts[s] || 0), x + 10, 158);
    doc.fillColor(MUTED).font('Helvetica').fontSize(8.5).text(s === 'info' ? 'Informational' : cap(s), x + 10, 182);
  });
  doc.y = 214;
  doc.x = 56;

  heading('Summary');
  para(report.summary || 'No summary.');
  if (report.topActions?.length) {
    heading('Fix first', 11);
    report.topActions.forEach((a, i) => para(`${i + 1}. ${a}`));
  }

  heading('Findings');
  if (!genuine.length) para('No genuine issues were found by the checks that ran.', { color: MUTED });
  for (const f of genuine) {
    const w = written.get(f.key) || {};
    if (doc.y > doc.page.height - 200) doc.addPage();
    rule();
    doc.font('Helvetica-Bold').fontSize(8.5).fillColor(COLORS[f.severity]).text(`${f.severity === 'info' ? 'INFORMATIONAL' : f.severity.toUpperCase()}   CVSS ${f.score.toFixed(1)}   ${f.key}`);
    doc.moveDown(0.2).font('Helvetica-Bold').fontSize(11.5).fillColor(INK).text(t(w.title || f.title));
    doc.moveDown(0.3);
    for (const [label, value] of [['What it is', w.what], ['Why it matters', w.why], ['How to fix it', w.fix]]) {
      if (!value) continue;
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text(label, { continued: false });
      para(value);
      doc.moveDown(0.25);
    }
    doc.font('Helvetica').fontSize(8.5).fillColor(MUTED).text(t(`Evidence: ${f.evidence}`), { lineGap: 1.5 });
    doc.text(t(`Rating: ${f.vector}. ${f.vectorReason || ''}`), { lineGap: 1.5 });
    doc.text(t(`Found by: ${(f.foundBy || []).join(' and ')}${f.closerLook ? `; confirmed after a closer look (${f.closerLook.method})` : ''}.`));
    if (f.references?.length) doc.text(t(`Reference: ${f.references[0]}`));
  }

  doc.addPage();
  heading('How this assessment was done', 14);
  const auth = scan.auth_proof || {};
  para(`Authorization: ${auth.method === 'dns' ? 'DNS TXT record' : 'verification file on the site'}, confirmed again at ${auth.at || 'scan start'}.`);
  para(`Scope: ${scan.host} only. ${scan.plan?.scope || ''}`);
  para(`Checks run: ${(scan.checks?.groups || []).map((g) => g.name).join(', ')}.`);
  if (scan.checks?.skipped?.length) para(`Checks skipped: ${scan.checks.skipped.map((g) => `${g.name} (${g.reason})`).join('; ')}.`);
  const job = scan.scan_job || {};
  para(job.failed ? `Nuclei could not run (${job.lastError}); only the built-in header, cookie, TLS and DNS checks ran.` : job.unreachable ? 'Nuclei ran but could not reach the site, so its checks did not count; the findings come from the built-in header, cookie, TLS and DNS checks.' : `Scanner: Nuclei ${String(job.version || '').replace(/^version:?\s*/i, '')} with community templates, run in ${job.where || 'a sandbox'}, limited to the verified host.`);
  para('Built-in checks: security headers, cookies, TLS certificate and protocols, SPF, DMARC and CAA records, following the OWASP Secure Headers Project and Mozilla Server Side TLS guidance.');
  para('Never run: templates tagged as intrusive, denial of service, fuzzing, brute force, default logins, injection, traversal, or any check that needs an outside callback server.');

  const fps = (scan.findings || []).filter((f) => f.verdict === 'false_positive' || f.verdict === 'unconfirmed');
  if (fps.length) {
    heading('Results set aside by triage', 12);
    for (const f of fps) para(`${f.key} ${f.title}: ${f.verdict === 'unconfirmed' ? 'Unconfirmed. ' : 'False alarm. '}${f.reason}`, { color: MUTED });
  }
  if (scan.technologies?.length || scan.recon?.technologies?.length) {
    heading('Technology detected', 12);
    para([...(scan.recon?.technologies || []).map((x) => `${x.name}${x.version ? ` ${x.version}` : ''}`)].join(', ') || 'None', { color: MUTED });
  }
  para('Raw scan results are kept with this report and can be downloaded from the app as JSON.', { color: MUTED });
  doc.end();
  return doc;
}
