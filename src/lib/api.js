// Small fetch wrapper. Each browser gets a random visitor id, so people only see their own
// sites and assessments. The owner key, when set, is kept in this browser only.
function visitorId() {
  let id = localStorage.getItem('ss-visitor');
  if (!id) {
    id = crypto.randomUUID();
    localStorage.setItem('ss-visitor', id);
  }
  return id;
}
export const ownerKey = {
  get: () => localStorage.getItem('ss-owner-key') || '',
  set: (v) => (v ? localStorage.setItem('ss-owner-key', v) : localStorage.removeItem('ss-owner-key')),
};

export async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(`/api${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'x-visitor': visitorId(), ...(ownerKey.get() ? { 'x-owner-key': ownerKey.get() } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

/** Downloads a file through fetch, so the visitor and owner headers are sent. */
export async function download(path, filename) {
  const res = await fetch(`/api${path}`, { headers: { 'x-visitor': visitorId(), ...(ownerKey.get() ? { 'x-owner-key': ownerKey.get() } : {}) } });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Download failed');
  const blob = await res.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
