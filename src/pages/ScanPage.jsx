import { useEffect, useRef, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import { Download, FileJson, Square, Trash2 } from 'lucide-react';
import { api, download } from '../lib/api.js';
import { Button, Card, Eyebrow, Notice, Spinner, StatusPill } from '../components/ui.jsx';
import AgentTeam from '../components/AgentTeam.jsx';
import Report from '../components/Report.jsx';
import Activity from '../components/Activity.jsx';
import ScopeData from '../components/ScopeData.jsx';
import { when } from '../lib/format.js';

export default function ScanPage({ status }) {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');
  const [tab, setTab] = useState(null);
  const [busy, setBusy] = useState('');
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    api(`/scans/${id}`).then(setScan).catch((e) => setError(e.message));
    return () => {
      alive.current = false;
    };
  }, [id]);

  // While the assessment runs, this page moves it forward one step at a time.
  const running = scan?.status === 'running' && scan?.canManage;
  useEffect(() => {
    if (!running) return undefined;
    let timer;
    const tick = async () => {
      try {
        const next = await api(`/scans/${id}/advance`, { method: 'POST' });
        if (!alive.current) return;
        setScan(next);
        if (next.status === 'running') timer = setTimeout(tick, next.step === 'scan' ? 5000 : 1200);
      } catch (e) {
        if (alive.current) timer = setTimeout(tick, 6000);
      }
    };
    timer = setTimeout(tick, 400);
    return () => clearTimeout(timer);
  }, [running, id]);

  if (error) return <div className="mx-auto max-w-6xl px-5 py-16"><Notice tone="error">{error}</Notice></div>;
  if (!scan) return <div className="mx-auto max-w-6xl px-5 py-16"><Spinner /></div>;

  const done = scan.status === 'done';
  const current = tab || (done ? 'report' : 'activity');
  const tabs = [done && ['report', 'Report'], ['activity', 'Agent activity'], ['scope', 'Scope and data']].filter(Boolean);
  const job = scan.scan_job || {};

  const act = async (what) => {
    setBusy(what);
    try {
      if (what === 'stop') setScan(await api(`/scans/${id}/stop`, { method: 'POST' }));
      if (what === 'feature') setScan(await api(`/scans/${id}/feature`, { method: 'POST', body: { featured: !scan.featured } }));
      if (what === 'delete' && window.confirm('Delete this assessment and its report?')) {
        await api(`/scans/${id}`, { method: 'DELETE' });
        window.location.href = '/scans';
      }
      if (what === 'pdf') await download(`/scans/${id}/report.pdf`, `security-report-${scan.host}.pdf`);
      if (what === 'raw') await download(`/scans/${id}/raw.json`, `raw-results-${scan.host}.json`);
    } catch (e) {
      setError(e.message);
    }
    setBusy('');
  };

  return (
    <div className="mx-auto max-w-6xl px-5 py-10">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Eyebrow>Assessment {scan.featured ? '· sample report' : ''}</Eyebrow>
          <div className="mt-2 flex flex-wrap items-center gap-3">
            <h1 className="font-mono text-2xl font-medium tracking-tight">{scan.host}</h1>
            <StatusPill status={scan.status} />
          </div>
          <p className="mt-1 text-sm text-muted">{scan.status === 'done' ? `Finished ${when(scan.updated_at)}` : `Started ${when(scan.created_at)}`}{scan.status === 'running' ? ` · ${scan.stepLabel}` : ''}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {done && <Button variant="outline" size="sm" busy={busy === 'pdf'} onClick={() => act('pdf')}><Download className="size-3.5" />PDF report</Button>}
          {(done || scan.rawSize > 0) && <Button variant="outline" size="sm" busy={busy === 'raw'} onClick={() => act('raw')}><FileJson className="size-3.5" />Raw results</Button>}
          {running && <Button variant="danger" size="sm" busy={busy === 'stop'} onClick={() => act('stop')}><Square className="size-3.5" />Stop</Button>}
          {done && status?.owner && status?.passwordSet && <Button variant="ghost" size="sm" busy={busy === 'feature'} onClick={() => act('feature')}>{scan.featured ? 'Remove from samples' : 'Show as sample'}</Button>}
          {scan.canManage && !running && <Button variant="ghost" size="sm" busy={busy === 'delete'} onClick={() => act('delete')}><Trash2 className="size-3.5" /></Button>}
        </div>
      </div>

      {scan.status === 'blocked' && (
        <div className="mt-6"><Notice tone="error" title="The assessment stopped before contacting the site">{scan.error} {scan.target_id && <Link className="underline" to={`/verify/${scan.target_id}`}>Verify the site again</Link>}</Notice></div>
      )}
      {scan.status === 'failed' && <div className="mt-6"><Notice tone="error" title="The assessment could not finish">{scan.error}</Notice></div>}
      {scan.status === 'running' && !scan.canManage && <div className="mt-6"><Notice>This assessment is running in another browser.</Notice></div>}

      <div className="mt-8 grid gap-8 lg:grid-cols-[260px_1fr]">
        <aside className="space-y-6">
          <Card className="p-5">
            <Eyebrow>Agents</Eyebrow>
            <div className="mt-4"><AgentTeam scan={scan} compact /></div>
          </Card>
          {scan.step === 'scan' && scan.status === 'running' && (
            <Card className="p-5">
              <Eyebrow>Nuclei</Eyebrow>
              <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-ink/10">
                <div className="h-full bg-teal transition-all" style={{ width: `${Math.max(3, job.progress?.percent || 0)}%` }} />
              </div>
              <p className="mt-2 font-mono text-[11px] text-muted">
                {job.progress ? `${job.progress.percent}% · ${job.progress.requests} of ${job.progress.total} requests · ${job.progress.matched} matches` : 'Loading templates'}
              </p>
            </Card>
          )}
        </aside>

        <div className="min-w-0">
          <div className="mb-5 flex gap-1 border-b border-line">
            {tabs.map(([k, label]) => (
              <button key={k} onClick={() => setTab(k)} className={`-mb-px border-b-2 px-3 pb-2.5 text-sm ${current === k ? 'border-ink font-medium text-ink' : 'border-transparent text-muted hover:text-ink'}`}>
                {label}
              </button>
            ))}
          </div>
          {current === 'report' && <Report scan={scan} />}
          {current === 'activity' && <Activity scan={scan} />}
          {current === 'scope' && <ScopeData scan={scan} />}
        </div>
      </div>
    </div>
  );
}
