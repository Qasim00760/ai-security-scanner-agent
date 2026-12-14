import { useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { Card, Eyebrow, SeverityTag } from './ui.jsx';
import { SEVERITIES, severityLabel, plural } from '../lib/format.js';

const BAR = { critical: 'bg-sev-critical', high: 'bg-sev-high', medium: 'bg-sev-medium', low: 'bg-sev-low', info: 'bg-sev-info/40' };
const EFFORT = { quick: 'Quick fix', moderate: 'Moderate effort', involved: 'Involved change' };

function Finding({ f, w, open, onToggle }) {
  return (
    <li className="border-b border-line last:border-0">
      <button onClick={onToggle} className="flex w-full items-start gap-3 px-5 py-4 text-left hover:bg-paper/60">
        <SeverityTag severity={f.severity} score={f.score} />
        <span className="min-w-0 flex-1">
          <span className="block text-[15px] font-medium leading-snug">{w?.title || f.title}</span>
          {!open && w?.what && <span className="mt-0.5 block truncate text-[13px] text-muted">{w.what}</span>}
        </span>
        <ChevronDown className={`mt-0.5 size-4 shrink-0 text-muted transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <div className="space-y-4 px-5 pb-5 pl-[1.25rem] sm:pl-[7.5rem]">
          {[['What it is', w?.what], ['Why it matters', w?.why], ['How to fix it', w?.fix]].map(([label, text]) =>
            text ? (
              <div key={label}>
                <p className="text-xs font-semibold uppercase tracking-wide text-muted">{label}</p>
                <p className="mt-1 text-sm leading-relaxed">{text}</p>
              </div>
            ) : null,
          )}
          <div className="rounded-md border border-line bg-paper px-3 py-2.5">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted">Evidence</p>
            <p className="mt-1 break-words font-mono text-[12px] leading-relaxed">{f.evidence}</p>
          </div>
          <dl className="grid gap-x-6 gap-y-2 text-[13px] sm:grid-cols-2">
            <div><dt className="text-muted">CVSS 3.1</dt><dd className="font-mono text-[12px]">{f.vector}</dd></div>
            <div><dt className="text-muted">Found by</dt><dd>{(f.foundBy || []).join(' and ')}{f.templateId ? ` (${f.templateId})` : ''}</dd></div>
            <div className="sm:col-span-2"><dt className="text-muted">Why this rating</dt><dd>{f.vectorReason || f.reason}</dd></div>
            {f.closerLook && <div className="sm:col-span-2"><dt className="text-muted">Closer look</dt><dd>Confirmed after the triage agent {f.closerLook.method}.</dd></div>}
            {w?.effort && <div><dt className="text-muted">Effort</dt><dd>{EFFORT[w.effort]}</dd></div>}
            {f.references?.[0] && <div><dt className="text-muted">Reference</dt><dd><a className="break-all text-teal underline" href={f.references[0]} target="_blank" rel="noreferrer">{f.references[0].replace(/^https?:\/\//, '').slice(0, 60)}</a></dd></div>}
          </dl>
        </div>
      )}
    </li>
  );
}

export default function Report({ scan }) {
  const report = scan.report || {};
  const order = (f) => SEVERITIES.indexOf(f.severity) * 100 - (f.score || 0);
  const genuine = (scan.findings || []).filter((f) => f.verdict === 'genuine').sort((a, b) => order(a) - order(b));
  const setAside = (scan.findings || []).filter((f) => f.verdict === 'false_positive' || f.verdict === 'unconfirmed');
  const written = new Map((report.findings || []).map((w) => [w.key, w]));
  const [open, setOpen] = useState(() => new Set(genuine.slice(0, 1).map((f) => f.key)));
  const counts = scan.counts || {};
  const total = genuine.length;
  const toggle = (k) => setOpen((s) => {
    const n = new Set(s);
    n.has(k) ? n.delete(k) : n.add(k);
    return n;
  });

  return (
    <div className="space-y-6">
      <Card className="p-6">
        <Eyebrow>Summary</Eyebrow>
        <p className="mt-3 text-[15px] leading-relaxed">{report.summary}</p>
        <div className="mt-6 grid grid-cols-5 gap-2">
          {SEVERITIES.map((s) => (
            <div key={s} className="rounded-md bg-paper px-3 py-2.5">
              <p className={`text-2xl font-semibold ${counts[s] ? '' : 'text-ink/30'}`}>{counts[s] || 0}</p>
              <p className="text-[11px] text-muted">{severityLabel(s)}</p>
            </div>
          ))}
        </div>
        {total > 0 && (
          <div className="mt-3 flex h-1.5 overflow-hidden rounded-full bg-ink/5">
            {SEVERITIES.map((s) => (counts[s] ? <div key={s} className={BAR[s]} style={{ width: `${(counts[s] / total) * 100}%` }} /> : null))}
          </div>
        )}
        {report.topActions?.length > 0 && (
          <div className="mt-6 border-t border-line pt-5">
            <p className="text-sm font-semibold">Fix first</p>
            <ol className="mt-2 space-y-1.5">
              {report.topActions.map((a, i) => (
                <li key={i} className="flex gap-3 text-sm"><span className="font-mono text-muted">{i + 1}</span>{a}</li>
              ))}
            </ol>
          </div>
        )}
      </Card>

      <div>
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-lg font-semibold">Findings</h2>
          <span className="text-xs text-muted">{plural(total, 'confirmed issue')}, highest risk first</span>
        </div>
        {total ? (
          <Card><ul>{genuine.map((f) => <Finding key={f.key} f={f} w={written.get(f.key)} open={open.has(f.key)} onToggle={() => toggle(f.key)} />)}</ul></Card>
        ) : (
          <p className="text-sm text-muted">The checks that ran found no genuine issues.</p>
        )}
      </div>

      {setAside.length > 0 && (
        <div>
          <h2 className="text-lg font-semibold">Set aside by triage</h2>
          <p className="mt-1 text-sm text-muted">Results the scanners reported that the triage agent did not confirm, with its reason.</p>
          <ul className="mt-3 divide-y divide-line rounded-lg border border-line bg-panel">
            {setAside.map((f) => (
              <li key={f.key} className="px-5 py-3 text-sm">
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className="font-mono text-[11px] uppercase text-muted">{f.verdict === 'unconfirmed' ? 'Unconfirmed' : 'False alarm'}</span>
                  <span className="font-medium">{f.title}</span>
                </div>
                <p className="mt-0.5 text-muted">{f.reason}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
