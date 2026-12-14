import { useState } from 'react';
import { Check, Copy, LoaderCircle } from 'lucide-react';
import { severityLabel } from '../lib/format.js';

export function Button({ variant = 'primary', size = 'md', className = '', busy, children, ...props }) {
  const look = {
    primary: 'bg-ink text-paper hover:bg-ink-2 disabled:bg-ink/40',
    teal: 'bg-teal text-white hover:bg-teal/90 disabled:bg-teal/40',
    outline: 'border border-ink/20 bg-panel text-ink hover:border-ink/50 disabled:opacity-50',
    ghost: 'text-ink hover:bg-ink/5 disabled:opacity-50',
    danger: 'border border-sev-critical/30 text-sev-critical hover:bg-sev-critical/5 disabled:opacity-50',
  }[variant];
  const sizes = { sm: 'h-8 px-3 text-[13px]', md: 'h-10 px-4 text-sm', lg: 'h-12 px-5 text-[15px]' }[size];
  return (
    <button className={`inline-flex items-center justify-center gap-2 rounded-md font-medium transition-colors disabled:cursor-not-allowed ${look} ${sizes} ${className}`} disabled={busy || props.disabled} {...props}>
      {busy && <LoaderCircle className="size-4 animate-spin" />}
      {children}
    </button>
  );
}

export const Card = ({ className = '', children }) => <section className={`rounded-lg border border-line bg-panel ${className}`}>{children}</section>;

export const Eyebrow = ({ children, className = '' }) => <p className={`font-mono text-[11px] uppercase tracking-[0.14em] text-muted ${className}`}>{children}</p>;

const SEV = {
  critical: 'bg-sev-critical text-white',
  high: 'bg-sev-high text-white',
  medium: 'bg-sev-medium text-white',
  low: 'bg-sev-low text-white',
  info: 'bg-sev-info/10 text-sev-info',
};
export function SeverityTag({ severity, score }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wide ${SEV[severity] || SEV.info}`}>
      {severityLabel(severity)}
      {score !== undefined && score !== null && <span className="opacity-80">{Number(score).toFixed(1)}</span>}
    </span>
  );
}

const STATUS = {
  running: ['Running', 'bg-teal-soft text-teal'],
  done: ['Report ready', 'bg-ink text-paper'],
  blocked: ['Stopped: not authorized', 'bg-sev-critical/10 text-sev-critical'],
  failed: ['Failed', 'bg-sev-high/10 text-sev-high'],
  stopped: ['Stopped', 'bg-ink/5 text-muted'],
  verified: ['Verified', 'bg-teal-soft text-teal'],
  pending: ['Not verified', 'bg-sev-medium/10 text-sev-medium'],
  expired: ['Verification expired', 'bg-sev-medium/10 text-sev-medium'],
};
export function StatusPill({ status }) {
  const [label, look] = STATUS[status] || [status, 'bg-ink/5 text-muted'];
  return <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${look}`}>{status === 'running' && <span className="size-1.5 animate-pulse rounded-full bg-teal" />}{label}</span>;
}

export function CopyField({ label, value }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-muted">{label}</p>
      <div className="flex items-stretch overflow-hidden rounded-md border border-line bg-paper">
        <code className="min-w-0 flex-1 break-all px-3 py-2 font-mono text-[13px]">{value}</code>
        <button onClick={copy} className="flex shrink-0 items-center gap-1.5 border-l border-line px-3 text-xs font-medium text-muted hover:bg-ink/5 hover:text-ink" aria-label={`Copy ${label}`}>
          {copied ? <Check className="size-3.5 text-teal" /> : <Copy className="size-3.5" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
    </div>
  );
}

export function Notice({ tone = 'neutral', title, children }) {
  const look = { neutral: 'border-line bg-paper', error: 'border-sev-critical/25 bg-sev-critical/5 text-sev-critical', ok: 'border-teal/25 bg-teal-soft text-teal', warn: 'border-sev-medium/30 bg-sev-medium/5 text-sev-medium' }[tone];
  return (
    <div className={`rounded-md border px-4 py-3 text-sm ${look}`}>
      {title && <p className="font-semibold">{title}</p>}
      {children && <div className={title ? 'mt-0.5' : ''}>{children}</div>}
    </div>
  );
}

export const Spinner = ({ className = '' }) => <LoaderCircle className={`size-5 animate-spin text-muted ${className}`} />;
