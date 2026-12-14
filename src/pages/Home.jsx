import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Ban, FileText } from 'lucide-react';
import { api } from '../lib/api.js';
import { Button, Card, Eyebrow, Notice } from '../components/ui.jsx';
import AgentTeam from '../components/AgentTeam.jsx';
import ScanTable from '../components/ScanTable.jsx';
import { when } from '../lib/format.js';

const NEVER = ['Exploit an issue or try to get in', 'Guess passwords or try default logins', 'Send injection or other attack payloads', 'Load test or slow the site down', 'Change anything on the site', 'Contact any host other than the verified one'];

export default function Home({ status }) {
  const navigate = useNavigate();
  const [url, setUrl] = useState('');
  const [declaration, setDeclaration] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [scans, setScans] = useState(null);
  const [samples, setSamples] = useState([]);

  useEffect(() => {
    api('/scans').then(setScans).catch(() => setScans([]));
    api('/samples').then(setSamples).catch(() => {});
  }, []);

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    if (!declaration) return setError('Choose whether you own the site or have permission to test it.');
    setBusy(true);
    try {
      const target = await api('/targets', { method: 'POST', body: { url, declaration } });
      navigate(`/verify/${target.id}`);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl px-5">
      <section className="grid gap-10 py-14 lg:grid-cols-[1.25fr_1fr] lg:py-20">
        <div>
          <Eyebrow>Website security assessment</Eyebrow>
          <h1 className="mt-3 max-w-xl text-4xl font-semibold leading-[1.1] tracking-tight sm:text-[44px]">Find known security issues on a website you own.</h1>
          <p className="mt-4 max-w-lg text-[15px] leading-relaxed text-muted">
            Six agents check the site for common, well documented issues and write a report you can act on. Nothing runs until you prove the site is yours, and nothing is ever exploited.
          </p>

          <Card className="mt-8 p-5 shadow-[0_1px_0_rgba(11,18,32,0.04)]">
            <form onSubmit={submit} className="space-y-4">
              <label className="block">
                <span className="text-sm font-medium">Website address</span>
                <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="yourdomain.com" required className="mt-1.5 h-11 w-full rounded-md border border-line bg-paper px-3 font-mono text-sm outline-none focus:border-ink/40 focus:bg-panel" />
              </label>
              <fieldset>
                <legend className="text-sm font-medium">Your authority to test it</legend>
                <div className="mt-1.5 grid gap-2 sm:grid-cols-2">
                  {[
                    ['owner', 'I own this website'],
                    ['permission', 'I have written permission from the owner'],
                  ].map(([value, label]) => (
                    <label key={value} className={`flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2.5 text-sm ${declaration === value ? 'border-ink bg-ink/[0.03]' : 'border-line hover:border-ink/30'}`}>
                      <input type="radio" name="declaration" value={value} checked={declaration === value} onChange={() => setDeclaration(value)} className="mt-0.5 accent-[#0b1220]" />
                      {label}
                    </label>
                  ))}
                </div>
              </fieldset>
              {error && <Notice tone="error">{error}</Notice>}
              <div className="flex flex-wrap items-center gap-3">
                <Button type="submit" size="lg" busy={busy}>
                  Continue to verification <ArrowRight className="size-4" />
                </Button>
                <span className="text-xs text-muted">Next you publish a one-time code on the site.</span>
              </div>
            </form>
          </Card>
          {status && !status.ready && <div className="mt-4"><Notice tone="warn">No language model is connected yet, so assessments cannot start. See How it works.</Notice></div>}
        </div>

        <div className="lg:pt-2">
          <Card className="p-6">
            <Eyebrow>The agent team</Eyebrow>
            <div className="mt-5">
              <AgentTeam />
            </div>
          </Card>
        </div>
      </section>

      {scans?.length > 0 && (
        <section className="pb-14">
          <div className="mb-3 flex items-end justify-between">
            <h2 className="text-lg font-semibold">Your assessments</h2>
            <Link to="/scans" className="text-sm text-muted hover:text-ink">See all</Link>
          </div>
          <ScanTable scans={scans.slice(0, 5)} />
        </section>
      )}

      <section className="grid gap-6 border-t border-line py-14 md:grid-cols-2">
        <div>
          <Eyebrow>Sample reports</Eyebrow>
          <h2 className="mt-2 text-lg font-semibold">See what a finished report looks like</h2>
          <div className="mt-4 space-y-2">
            {samples.length ? (
              samples.map((s) => (
                <Link key={s.id} to={`/scans/${s.id}`} className="flex items-center gap-3 rounded-md border border-line bg-panel px-4 py-3 hover:border-ink/30">
                  <FileText className="size-4 text-muted" />
                  <span className="font-mono text-sm">{s.host}</span>
                  <span className="ml-auto text-xs text-muted">{when(s.updated_at)}</span>
                </Link>
              ))
            ) : (
              <p className="text-sm text-muted">No sample reports have been published yet.</p>
            )}
          </div>
        </div>
        <div>
          <Eyebrow>Limits that always hold</Eyebrow>
          <h2 className="mt-2 text-lg font-semibold">What it will never do</h2>
          <ul className="mt-4 grid gap-2 sm:grid-cols-2">
            {NEVER.map((n) => (
              <li key={n} className="flex items-start gap-2 text-sm text-muted">
                <Ban className="mt-0.5 size-3.5 shrink-0 text-sev-critical/70" />
                {n}
              </li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  );
}
