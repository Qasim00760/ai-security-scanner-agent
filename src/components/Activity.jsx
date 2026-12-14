import { clock } from '../lib/format.js';
import { Spinner } from './ui.jsx';

const KIND = { ok: 'text-teal', stop: 'text-sev-critical', sendback: 'text-sev-medium', warn: 'text-sev-high', info: 'text-muted' };
const NAMES = { orchestrator: 'Orchestrator', authorization: 'Authorization', reconnaissance: 'Reconnaissance', scanning: 'Scanning', triage: 'Triage', reporting: 'Reporting' };

export default function Activity({ scan }) {
  const events = [...(scan.events || [])].reverse();
  return (
    <div>
      {scan.status === 'running' && (
        <div className="mb-4 flex items-center gap-3 rounded-md border border-line bg-panel px-4 py-3 text-sm">
          <Spinner className="size-4" />
          <span>{scan.stepLabel}</span>
        </div>
      )}
      <ol className="divide-y divide-line rounded-lg border border-line bg-panel">
        {events.map((e, i) => (
          <li key={i} className="grid grid-cols-[84px_120px_1fr] gap-3 px-4 py-3 text-sm max-sm:grid-cols-1 max-sm:gap-0.5">
            <span className="font-mono text-[11px] leading-5 text-muted">{clock(e.at)}</span>
            <span className={`font-mono text-[11px] uppercase leading-5 tracking-wide ${KIND[e.kind] || KIND.info}`}>{NAMES[e.agent] || e.agent}</span>
            <span className="leading-relaxed">{e.text}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}
