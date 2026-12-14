export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const severityLabel = (s) => (s === 'info' ? 'Informational' : s ? s[0].toUpperCase() + s.slice(1) : '');

export function when(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}
export const clock = (iso) => new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
