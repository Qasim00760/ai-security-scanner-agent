// Authorization agent. Gives the person a unique value, then checks for it itself, the same
// way Google Search Console verifies a site: a DNS TXT record on the domain, or a small file
// at a fixed address on the site. Nothing else in the system may touch the target until this
// check passes, and it is checked again right before every scan.
import crypto from 'node:crypto';
import config from '../lib/config.js';
import { txtRecords, publicAddresses, fetchPage } from '../lib/net.js';

export const FILE_PATH = '/.well-known/ai-security-scanner-verification.txt';
export const TXT_PREFIX = 'ai-security-scanner-verification=';

export const newToken = () => crypto.randomBytes(18).toString('hex');

/** What the person has to publish for each method. */
export function instructions(target) {
  return {
    dns: { type: 'TXT', name: target.host, value: `${TXT_PREFIX}${target.token}` },
    file: { url: `${target.url.replace(/\/$/, '')}${FILE_PATH}`, path: FILE_PATH, content: target.token },
  };
}

async function checkDns(target) {
  const expected = `${TXT_PREFIX}${target.token}`;
  const records = await txtRecords(target.host);
  const ours = records.filter((r) => r.startsWith(TXT_PREFIX));
  if (records.includes(expected)) return { ok: true, detail: `Found the TXT record on ${target.host}.` };
  if (ours.length) return { ok: false, detail: `A verification TXT record exists on ${target.host}, but its value does not match this request's token.` };
  return {
    ok: false,
    detail: records.length
      ? `${target.host} has ${records.length} TXT record${records.length === 1 ? '' : 's'}, none with this token. New records can take a few minutes to appear.`
      : `${target.host} has no TXT records yet. New records can take a few minutes to appear.`,
  };
}

async function checkFile(target) {
  const { file } = instructions(target);
  await publicAddresses(target.host);
  let res;
  try {
    res = await fetchPage(file.url, { host: target.host, maxBytes: 4096, timeoutMs: 8000 });
  } catch (err) {
    return { ok: false, detail: `Could not reach ${file.url}: ${err.message}.` };
  }
  if (res.offHostRedirect) return { ok: false, detail: `The file address redirects to another host (${new URL(res.offHostRedirect).host}). The file has to be served by ${target.host} itself.` };
  if (res.status !== 200) return { ok: false, detail: `${file.url} answered with status ${res.status}, so the file is not there yet.` };
  const firstLine = res.body.trim().split(/\r?\n/)[0].trim();
  if (firstLine === target.token) return { ok: true, detail: `Found the file at ${file.url} with the right token.` };
  return { ok: false, detail: `The file exists, but its first line is not this request's token.` };
}

/** Runs one check and returns { ok, method, detail, at }. Never throws. */
export async function verify(target, method) {
  const at = new Date().toISOString();
  try {
    const result = method === 'dns' ? await checkDns(target) : await checkFile(target);
    return { ...result, method, at };
  } catch (err) {
    return { ok: false, method, at, detail: err.message };
  }
}

export function isVerified(target) {
  if (!target || target.status !== 'verified' || !target.verified_at) return false;
  const age = Date.now() - new Date(target.verified_at).getTime();
  return age < config.limits.verificationDays * 86_400_000;
}
