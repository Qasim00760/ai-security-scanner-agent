import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../lib/api.js';
import ScanTable from '../components/ScanTable.jsx';
import { Button, Spinner } from '../components/ui.jsx';

export default function Scans() {
  const [scans, setScans] = useState(null);
  const [targets, setTargets] = useState([]);
  useEffect(() => {
    api('/scans').then(setScans).catch(() => setScans([]));
    api('/targets').then(setTargets).catch(() => {});
  }, []);
  return (
    <div className="mx-auto max-w-6xl px-5 py-12">
      <div className="mb-6 flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Assessments</h1>
          <p className="mt-1 text-sm text-muted">Only assessments started from this browser are listed.</p>
        </div>
        <Link to="/"><Button>New assessment</Button></Link>
      </div>
      {!scans ? <Spinner /> : scans.length ? <ScanTable scans={scans} /> : <p className="text-sm text-muted">No assessments yet.</p>}

      {targets.length > 0 && (
        <div className="mt-12">
          <h2 className="mb-3 text-lg font-semibold">Sites</h2>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {targets.map((t) => (
              <Link key={t.id} to={`/verify/${t.id}`} className="rounded-md border border-line bg-panel px-4 py-3 hover:border-ink/30">
                <p className="font-mono text-[13px]">{t.host}</p>
                <p className={`mt-1 text-xs ${t.status === 'verified' ? 'text-teal' : 'text-sev-medium'}`}>{t.status === 'verified' ? `Verified by ${t.verifiedVia === 'dns' ? 'DNS record' : 'file'}` : t.status === 'expired' ? 'Verification expired' : 'Not verified yet'}</p>
              </Link>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
