import { useEffect, useState } from 'react';
import { useNavigate, useParams, Link } from 'react-router-dom';
import { ArrowRight, CircleCheck, CircleX, FileCode2, Globe } from 'lucide-react';
import { api } from '../lib/api.js';
import { Button, Card, CopyField, Eyebrow, Notice, Spinner, StatusPill } from '../components/ui.jsx';
import { clock, when } from '../lib/format.js';

const METHODS = [
  { id: 'file', icon: FileCode2, title: 'Upload a file', note: 'Best for sites on Vercel, Netlify, GitHub Pages or any host where you control the files.' },
  { id: 'dns', icon: Globe, title: 'Add a DNS TXT record', note: 'Best when you manage the domain at a registrar or DNS provider.' },
];

export default function Verify() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [target, setTarget] = useState(null);
  const [method, setMethod] = useState('file');
  const [checking, setChecking] = useState(false);
  const [starting, setStarting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api(`/targets/${id}`).then(setTarget).catch((e) => setError(e.message));
  }, [id]);

  const check = async () => {
    setChecking(true);
    setError('');
    try {
      const res = await api(`/targets/${id}/verify`, { method: 'POST', body: { method } });
      setResult(res.result);
      setTarget(res.target);
    } catch (e) {
      setError(e.message);
    }
    setChecking(false);
  };

  const start = async () => {
    setStarting(true);
    setError('');
    try {
      const scan = await api('/scans', { method: 'POST', body: { targetId: id } });
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      setError(e.message);
      setStarting(false);
    }
  };

  if (error && !target) return <div className="mx-auto max-w-3xl px-5 py-16"><Notice tone="error">{error}</Notice></div>;
  if (!target) return <div className="mx-auto max-w-3xl px-5 py-16"><Spinner /></div>;
  const verified = target.status === 'verified';
  const ins = target.instructions;

  return (
    <div className="mx-auto max-w-4xl px-5 py-12">
      <Eyebrow>Step 2 of 3: prove you control the site</Eyebrow>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <h1 className="font-mono text-2xl font-medium tracking-tight">{target.host}</h1>
        <StatusPill status={target.status} />
      </div>
      <p className="mt-2 max-w-2xl text-sm leading-relaxed text-muted">
        The authorization agent looks up the value below itself. Typing it here is not enough; it has to be published on the site or its domain. Until it is found, no other agent contacts {target.host}.
      </p>

      {verified ? (
        <Card className="mt-8 border-teal/30 p-6">
          <div className="flex items-start gap-3">
            <CircleCheck className="mt-0.5 size-5 text-teal" />
            <div className="flex-1">
              <p className="font-semibold">Ownership confirmed</p>
              <p className="mt-1 text-sm text-muted">
                Verified {when(target.verifiedAt)} with {target.verifiedVia === 'dns' ? 'the DNS TXT record' : 'the verification file'}. Keep it published: it is checked again at the start of every assessment.
              </p>
              {error && <div className="mt-3"><Notice tone="error">{error}</Notice></div>}
              <Button className="mt-5" size="lg" variant="teal" busy={starting} onClick={start}>
                Start the assessment <ArrowRight className="size-4" />
              </Button>
            </div>
          </div>
        </Card>
      ) : (
        <>
          <div className="mt-8 grid gap-3 sm:grid-cols-2">
            {METHODS.map((m) => (
              <button key={m.id} onClick={() => setMethod(m.id)} className={`rounded-lg border p-4 text-left transition-colors ${method === m.id ? 'border-ink bg-panel' : 'border-line bg-panel/60 hover:border-ink/30'}`}>
                <div className="flex items-center gap-2">
                  <m.icon className="size-4" />
                  <span className="text-sm font-semibold">{m.title}</span>
                </div>
                <p className="mt-1 text-[13px] text-muted">{m.note}</p>
              </button>
            ))}
          </div>

          <Card className="mt-4 p-6">
            {method === 'file' ? (
              <div className="space-y-4">
                <ol className="list-decimal space-y-1 pl-5 text-sm text-muted">
                  <li>Create a plain text file whose only line is the code below.</li>
                  <li>Publish it so it opens at the address below. On Vercel or Vite projects, put it in <code className="font-mono text-ink">public{ins.file.path}</code> and deploy.</li>
                  <li>Open the address in your browser to make sure it shows the code, then press Check now.</li>
                </ol>
                <CopyField label="File content" value={ins.file.content} />
                <CopyField label="File address" value={ins.file.url} />
              </div>
            ) : (
              <div className="space-y-4">
                <ol className="list-decimal space-y-1 pl-5 text-sm text-muted">
                  <li>Open the DNS settings for your domain at your registrar or DNS provider.</li>
                  <li>Add a new record of type TXT with the host and value below. Some providers want the host as @ for the main domain.</li>
                  <li>Save it, wait a few minutes, then press Check now.</li>
                </ol>
                <div className="grid gap-4 sm:grid-cols-[120px_1fr]">
                  <CopyField label="Type" value="TXT" />
                  <CopyField label="Host / name" value={ins.dns.name} />
                </div>
                <CopyField label="Value" value={ins.dns.value} />
              </div>
            )}
            {error && <div className="mt-4"><Notice tone="error">{error}</Notice></div>}
            <div className="mt-6 flex items-center gap-3 border-t border-line pt-5">
              <Button busy={checking} onClick={check}>Check now</Button>
              <span className="text-xs text-muted">The code is unique to this request and to {target.host}.</span>
            </div>
          </Card>
        </>
      )}

      {(result || target.attempts?.length > 0) && (
        <div className="mt-8">
          <h2 className="text-sm font-semibold">Checks by the authorization agent</h2>
          <ul className="mt-3 divide-y divide-line rounded-lg border border-line bg-panel">
            {target.attempts.map((a, i) => (
              <li key={i} className="flex items-start gap-3 px-4 py-3 text-sm">
                {a.ok ? <CircleCheck className="mt-0.5 size-4 shrink-0 text-teal" /> : <CircleX className="mt-0.5 size-4 shrink-0 text-sev-critical" />}
                <div className="min-w-0 flex-1">
                  <p>{a.detail}</p>
                  <p className="mt-0.5 font-mono text-[11px] text-muted">{a.method === 'dns' ? 'DNS TXT' : 'File'} check{a.purpose === 'scan start' ? ' at assessment start' : ''}, {clock(a.at)}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="mt-8 text-xs text-muted">Wrong address? <Link to="/" className="underline">Start again</Link>.</p>
    </div>
  );
}
