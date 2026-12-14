import { useState } from 'react';
import { api, ownerKey } from '../lib/api.js';
import { Button, Card, Eyebrow, Notice } from '../components/ui.jsx';
import AgentTeam from '../components/AgentTeam.jsx';

export default function About({ status, onOwnerChange }) {
  const [key, setKey] = useState('');
  const [msg, setMsg] = useState('');
  const signIn = async (e) => {
    e.preventDefault();
    ownerKey.set(key);
    const res = await api('/owner/check', { method: 'POST' }).catch(() => ({ owner: false }));
    if (!res.owner) ownerKey.set('');
    setMsg(res.owner ? 'Signed in as the owner on this browser.' : 'That password is not right.');
    setKey('');
    onOwnerChange();
  };
  const c = status?.connections || {};
  return (
    <div className="mx-auto max-w-5xl px-5 py-12">
      <h1 className="text-2xl font-semibold tracking-tight">How it works</h1>
      <p className="mt-2 max-w-2xl text-sm leading-relaxed text-muted">
        An orchestrator agent runs five specialist agents in order and checks each one's work before the next starts. The scan itself uses Nuclei, an open source scanner with thousands of community maintained templates, inside a private Vercel Sandbox whose firewall only lets it reach the verified site.
      </p>

      <div className="mt-8 grid gap-6 md:grid-cols-[1.2fr_1fr]">
        <Card className="p-6">
          <Eyebrow>Order of work</Eyebrow>
          <div className="mt-5"><AgentTeam /></div>
        </Card>
        <div className="space-y-6">
          <Card className="p-6">
            <Eyebrow>Safety limits</Eyebrow>
            <ul className="mt-3 space-y-2 text-sm text-muted">
              <li>Ownership is proved with a DNS TXT record or a file, and checked again at the start of every assessment.</li>
              <li>Only the verified host is contacted, at {status?.limits?.rateLimit || 10} requests per second at most.</li>
              <li>Private and internal network addresses are refused.</li>
              <li>Nuclei templates tagged {status?.deniedTags?.slice(0, 8).join(', ')} and similar are never loaded.</li>
              <li>A scan stops after {status?.limits?.maxMinutes || 20} minutes.</li>
            </ul>
          </Card>
          <Card className="p-6">
            <Eyebrow>Check groups</Eyebrow>
            <ul className="mt-3 space-y-2">
              {(status?.checkGroups || []).map((g) => <li key={g.id} className="text-sm"><span className="font-medium">{g.name}</span>{g.always && <span className="ml-2 font-mono text-[10px] uppercase text-teal">always</span>}<span className="block text-[13px] text-muted">{g.why}</span></li>)}
            </ul>
          </Card>
        </div>
      </div>

      <div className="mt-10 grid gap-6 md:grid-cols-2">
        <Card className="p-6">
          <Eyebrow>Connections</Eyebrow>
          <ul className="mt-3 space-y-1.5 text-sm">
            <li>Database: {c.database ? 'Supabase' : 'files on this computer'}</li>
            <li>Language model: {c.model ? c.model[0].toUpperCase() + c.model.slice(1) : 'not connected'}{c.groq && c.gemini ? ', Groq as fallback' : ''}</li>
            <li>Scanner runs in: {c.scanner === 'sandbox' ? 'Vercel Sandbox' : 'this computer'}</li>
          </ul>
        </Card>
        {status?.passwordSet && (
          <Card className="p-6">
            <Eyebrow>Owner sign-in</Eyebrow>
            {status.owner ? (
              <div className="mt-3 flex items-center gap-3 text-sm">
                Signed in as the owner on this browser.
                <Button variant="ghost" size="sm" onClick={() => { ownerKey.set(''); onOwnerChange(); }}>Sign out</Button>
              </div>
            ) : (
              <form onSubmit={signIn} className="mt-3 flex gap-2">
                <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder="Owner password" className="h-10 flex-1 rounded-md border border-line bg-paper px-3 text-sm outline-none focus:border-ink/40" />
                <Button type="submit">Sign in</Button>
              </form>
            )}
            {msg && <p className="mt-2 text-xs text-muted">{msg}</p>}
          </Card>
        )}
      </div>
    </div>
  );
}
