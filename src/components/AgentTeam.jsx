// The six agents, in the order the orchestrator runs them. Used on the home page and,
// with live states, on the assessment page.
export const AGENTS = [
  { id: 'authorization', name: 'Authorization', role: 'Confirms you control the site with a DNS record or a file, and stops everything if it cannot.', steps: ['authorize'] },
  { id: 'orchestrator', name: 'Orchestrator', role: 'Plans the assessment, decides what runs next and sends weak work back.', steps: ['plan'] },
  { id: 'reconnaissance', name: 'Reconnaissance', role: 'Reads DNS, headers, TLS and the software in use, and keeps what matters.', steps: ['recon'] },
  { id: 'scanning', name: 'Vulnerability scanning', role: 'Picks the checks that fit this site and runs Nuclei with community templates.', steps: ['select', 'prepare', 'scan'] },
  { id: 'triage', name: 'Analysis and triage', role: 'Removes false alarms, looks closer when unsure, and rates each issue with CVSS.', steps: ['triage', 'closer_look'] },
  { id: 'reporting', name: 'Reporting', role: 'Explains each issue in plain language: what it is, why it matters, how to fix it.', steps: ['report'] },
];

const ORDER = ['authorize', 'plan', 'recon', 'select', 'prepare', 'scan', 'triage', 'closer_look', 'report', 'done'];

export function agentState(agent, scan) {
  if (!scan) return 'idle';
  const current = ORDER.indexOf(scan.step);
  const first = ORDER.indexOf(agent.steps[0]);
  const last = ORDER.indexOf(agent.steps[agent.steps.length - 1]);
  if (scan.status === 'blocked') return agent.id === 'authorization' ? 'stopped' : 'skipped';
  if (current > last) return 'done';
  if (current >= first && current <= last) {
    if (scan.status === 'running') return 'working';
    if (scan.status === 'failed' || scan.status === 'stopped') return 'stopped';
  }
  return 'waiting';
}

const DOT = {
  idle: 'border-ink/20 bg-panel',
  waiting: 'border-ink/20 bg-panel',
  working: 'border-teal bg-teal animate-pulse',
  done: 'border-ink bg-ink',
  stopped: 'border-sev-critical bg-sev-critical',
  skipped: 'border-ink/15 bg-ink/5',
};
const LABEL = { working: 'Working', done: 'Done', stopped: 'Stopped', skipped: 'Not started', waiting: 'Waiting' };

export default function AgentTeam({ scan, compact = false }) {
  return (
    <ol className="relative">
      {AGENTS.map((a, i) => {
        const state = agentState(a, scan);
        const sentBack = scan && (scan.events || []).some((e) => e.kind === 'sendback' && e.text.toLowerCase().includes(a.id === 'reconnaissance' ? 'reconnaissance' : a.id === 'scanning' ? 'check selection' : a.id === 'reporting' ? 'report' : a.id));
        return (
          <li key={a.id} className="relative flex gap-3 pb-5 last:pb-0">
            {i < AGENTS.length - 1 && <span className="absolute left-[7px] top-5 h-[calc(100%-12px)] w-px bg-line" />}
            <span className={`relative z-10 mt-1 size-[15px] shrink-0 rounded-full border-2 ${DOT[state]}`} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-baseline gap-x-2">
                <p className="text-sm font-semibold">{a.name}</p>
                {scan && <span className={`font-mono text-[11px] ${state === 'working' ? 'text-teal' : state === 'stopped' ? 'text-sev-critical' : 'text-muted'}`}>{LABEL[state]}</span>}
                {sentBack && <span className="font-mono text-[11px] text-sev-medium">sent back once</span>}
              </div>
              {!compact && <p className="mt-0.5 text-[13px] leading-snug text-muted">{a.role}</p>}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
