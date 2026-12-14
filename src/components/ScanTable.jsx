import { Link } from 'react-router-dom';
import { StatusPill } from './ui.jsx';
import { SEVERITIES, when } from '../lib/format.js';

const DOT = { critical: 'bg-sev-critical', high: 'bg-sev-high', medium: 'bg-sev-medium', low: 'bg-sev-low', info: 'bg-sev-info/50' };

export default function ScanTable({ scans }) {
  return (
    <div className="overflow-hidden rounded-lg border border-line bg-panel">
      <table className="w-full text-sm">
        <thead className="border-b border-line bg-paper/60 text-left text-xs text-muted">
          <tr>
            <th className="px-4 py-2.5 font-medium">Site</th>
            <th className="px-4 py-2.5 font-medium">Status</th>
            <th className="hidden px-4 py-2.5 font-medium md:table-cell">Findings</th>
            <th className="px-4 py-2.5 text-right font-medium">Started</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id} className="border-b border-line last:border-0 hover:bg-paper/60">
              <td className="px-4 py-3">
                <Link to={`/scans/${s.id}`} className="font-mono text-[13px] hover:underline">{s.host}</Link>
                {s.featured && <span className="ml-2 font-mono text-[10px] uppercase text-teal">sample</span>}
              </td>
              <td className="px-4 py-3"><StatusPill status={s.status} /></td>
              <td className="hidden px-4 py-3 md:table-cell">
                {s.counts ? (
                  <span className="flex items-center gap-3 font-mono text-xs text-muted">
                    {SEVERITIES.map((sev) => (
                      <span key={sev} className="flex items-center gap-1" title={sev}>
                        <span className={`size-2 rounded-full ${DOT[sev]}`} />
                        {s.counts[sev] || 0}
                      </span>
                    ))}
                  </span>
                ) : (
                  <span className="text-xs text-muted">{s.status === 'running' ? 'In progress' : '-'}</span>
                )}
              </td>
              <td className="px-4 py-3 text-right text-xs text-muted">{when(s.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
