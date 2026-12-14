import { Card, Eyebrow } from './ui.jsx';

const Row = ({ label, children }) => (
  <div className="grid gap-1 border-b border-line py-3 last:border-0 sm:grid-cols-[180px_1fr]">
    <dt className="text-sm text-muted">{label}</dt>
    <dd className="min-w-0 text-sm">{children}</dd>
  </div>
);

export default function ScopeData({ scan }) {
  const r = scan.recon || {};
  const b = scan.recon_brief || {};
  const job = scan.scan_job || {};
  const auth = scan.auth_proof || {};
  return (
    <div className="space-y-6">
      <Card className="px-6 py-3">
        <dl>
          <Row label="Authorization">{auth.confirmed ? `${auth.method === 'dns' ? 'DNS TXT record' : 'Verification file'}, confirmed again at the start: ${auth.detail}` : 'Not confirmed'}</Row>
          <Row label="Scope">{scan.plan?.scope || `${scan.host} only`}</Row>
          {scan.plan?.objective && <Row label="Plan">{scan.plan.objective}</Row>}
          {scan.plan?.limits?.length > 0 && <Row label="Limits">{scan.plan.limits.join(' ')}</Row>}
          <Row label="Scanner">{job.failed ? `Nuclei could not run: ${job.lastError}` : job.unreachable ? 'Nuclei ran but could not reach the site; findings come from the built-in checks.' : job.version ? `Nuclei ${job.version.replace(/^version:?\s*/i, '')} in ${job.where}${job.timedOut ? ', stopped at the time limit' : ''}` : 'Not started'}</Row>
          {job.progress && <Row label="Requests">{`${job.progress.requests} sent, ${job.progress.errors || 0} failed, ${job.progress.matched} matched`}</Row>}
          {job.command && <Row label="Command"><code className="block break-all font-mono text-[11px] leading-relaxed text-muted">{job.command}</code></Row>}
          <Row label="Models">{Object.entries(scan.models || {}).map(([k, v]) => `${k}: ${v}`).join(' · ') || '-'}</Row>
        </dl>
      </Card>

      {scan.checks && (
        <Card className="p-6">
          <Eyebrow>Checks chosen by the scanning agent</Eyebrow>
          <ul className="mt-3 space-y-2">
            {scan.checks.groups.map((g) => <li key={g.id} className="text-sm"><span className="font-medium">{g.name}.</span> <span className="text-muted">{g.reason}</span></li>)}
          </ul>
          {scan.checks.skipped?.length > 0 && (
            <>
              <p className="mt-5 text-sm font-semibold">Skipped</p>
              <ul className="mt-2 space-y-1.5">{scan.checks.skipped.map((g) => <li key={g.id} className="text-sm text-muted">{g.name}: {g.reason}</li>)}</ul>
            </>
          )}
        </Card>
      )}

      {b.summary && (
        <Card className="p-6">
          <Eyebrow>Reconnaissance brief</Eyebrow>
          <p className="mt-3 text-sm leading-relaxed">{b.summary} {b.hosting}</p>
          {b.worth_checking?.length > 0 && (
            <ul className="mt-4 space-y-1.5">{b.worth_checking.map((w, i) => <li key={i} className="text-sm"><span className="font-medium">{w.area}:</span> <span className="text-muted">{w.reason}</span></li>)}</ul>
          )}
        </Card>
      )}

      {r.dns && (
        <Card className="px-6 py-3">
          <dl>
            <Row label="Addresses"><span className="font-mono text-[12px]">{r.dns.addresses?.join(', ')}</span></Row>
            <Row label="Technology">{(r.technologies || []).map((t) => `${t.name}${t.version ? ` ${t.version}` : ''}`).join(', ') || 'None detected'}</Row>
            <Row label="TLS">{r.tls?.ok ? `${r.tls.protocol}, certificate from ${r.tls.issuer}, valid until ${r.tls.validTo}` : r.tls?.error || '-'}</Row>
            <Row label="Mail records">{`SPF ${r.dns.spf?.length ? 'present' : 'missing'}, DMARC ${r.dns.dmarc?.length ? 'present' : 'missing'}, MX ${r.dns.mx?.length || 0}`}</Row>
            <Row label="Response headers">
              <div className="max-h-56 overflow-auto rounded border border-line bg-paper p-2 font-mono text-[11px] leading-relaxed">
                {Object.entries(r.https?.headers || {}).map(([k, v]) => <div key={k} className="break-all"><span className="text-muted">{k}:</span> {v}</div>)}
              </div>
            </Row>
          </dl>
        </Card>
      )}
    </div>
  );
}
