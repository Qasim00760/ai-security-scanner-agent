// Network access to the target. Every request the app itself makes goes through here, so the
// same rules always apply: public addresses only, the verified host only, a short timeout,
// a size cap, and a user agent that says who is asking.
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dns from 'node:dns';
import net from 'node:net';
import config from './config.js';

/* ---------- Addresses ---------- */

const PRIVATE_V4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
const v4ToInt = (ip) => ip.split('.').reduce((n, part) => (n << 8) + Number(part), 0) >>> 0;

/** True for loopback, private, link-local, carrier-grade NAT, documentation and multicast ranges. */
export function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const n = v4ToInt(ip);
    return PRIVATE_V4.some(([base, bits]) => (n >>> (32 - bits)) === (v4ToInt(base) >>> (32 - bits)));
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateAddress(mapped[1]);
    return /^(fc|fd|fe8|fe9|fea|feb|ff)/.test(lower) || lower.startsWith('2001:db8');
  }
  return true;
}

const allowPrivate = () => config.allowPrivateTargets;

/**
 * Turns what a person typed into a clean https address and host name.
 * Only host names are accepted: an IP address cannot be verified with a DNS record,
 * and a bare IP is the usual way to aim a scanner at something it should not touch.
 */
export function normalizeTarget(input) {
  let text = String(input || '').trim();
  if (!text) throw new Error('Enter the address of the website.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `https://${text}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error('That does not look like a website address.');
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Only http and https addresses can be checked.');
  if (url.username || url.password) throw new Error('Leave the user name and password out of the address.');
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const testHost = allowPrivate() && (host === 'localhost' || net.isIP(host));
  if (!testHost) {
    if (net.isIP(host.replace(/^\[|\]$/g, ''))) throw new Error('Use the domain name of the site, not an IP address.');
    if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) throw new Error('That is not a valid domain name.');
    if (/(^|\.)(localhost|local|internal|intranet|lan|home|corp|test|invalid|example)$/.test(host)) throw new Error('Only public websites can be checked.');
  }
  const port = url.port ? `:${url.port}` : '';
  return { host, origin: `${url.protocol}//${host}${port}`, url: `${url.protocol}//${host}${port}/` };
}

/* ---------- DNS ---------- */

const resolver = new dns.promises.Resolver({ timeout: 4000, tries: 2 });
// Public resolvers, so a record that was just added is seen without waiting for a local cache.
resolver.setServers(['1.1.1.1', '8.8.8.8']);

let dnsOverride = null;
/** Tests replace DNS answers with fixed ones. */
export function setTestDns(fn) {
  dnsOverride = fn;
}

async function viaDoh(name, type) {
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
    headers: { accept: 'application/dns-json' },
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw new Error(`DNS over HTTPS answered ${res.status}`);
  const body = await res.json();
  if (body.Status === 3) return [];
  const codes = { A: 1, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, NS: 2, CAA: 257 };
  return (body.Answer || [])
    .filter((a) => a.type === codes[type])
    .map((a) => (type === 'TXT' ? [a.data.replace(/^"|"$/g, '').replace(/" "/g, '')] : a.data));
}

/** One DNS lookup. Returns [] when the name has no such record. */
export async function lookup(name, type) {
  if (dnsOverride) return dnsOverride(name, type);
  const methods = { A: 'resolve4', AAAA: 'resolve6', CNAME: 'resolveCname', MX: 'resolveMx', TXT: 'resolveTxt', NS: 'resolveNs', CAA: 'resolveCaa' };
  try {
    return await resolver[methods[type]](name);
  } catch (err) {
    if (['ENODATA', 'ENOTFOUND', 'NXDOMAIN'].includes(err.code)) return [];
    try {
      return await viaDoh(name, type);
    } catch {
      throw new Error(`DNS lookup for ${type} ${name} failed (${err.code || err.message})`);
    }
  }
}

/** TXT records joined into plain strings. */
export async function txtRecords(name) {
  const rows = await lookup(name, 'TXT');
  return rows.map((r) => (Array.isArray(r) ? r.join('') : String(r)));
}

/** Resolves a host and refuses it when any address is private. */
export async function publicAddresses(host) {
  if (allowPrivate() && (host === 'localhost' || net.isIP(host))) return [host === 'localhost' ? '127.0.0.1' : host];
  const [v4, v6] = await Promise.all([lookup(host, 'A').catch(() => []), lookup(host, 'AAAA').catch(() => [])]);
  const all = [...v4, ...v6];
  if (!all.length) throw new Error(`${host} does not resolve to any address.`);
  const bad = all.filter((ip) => isPrivateAddress(ip));
  if (bad.length) throw new Error(`${host} points to a private address (${bad[0]}), so it cannot be checked.`);
  return all;
}

// Used by every socket the app opens to the target, so a DNS answer that changes between
// the check above and the connection (DNS rebinding) is still refused.
function guardedLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    const list = Array.isArray(addresses) ? addresses : [{ address: addresses, family: options.family || 4 }];
    if (!allowPrivate() && list.some((a) => isPrivateAddress(a.address))) {
      return callback(Object.assign(new Error(`${hostname} resolves to a private address`), { code: 'EPRIVATE' }));
    }
    if (options.all) return callback(null, list);
    return callback(null, list[0].address, list[0].family);
  });
}

/* ---------- HTTP ---------- */

let fetchOverride = null;
/** Tests can route requests to a local server. */
export function setTestFetch(fn) {
  fetchOverride = fn;
}

function requestOnce(url, { method = 'GET', headers = {}, maxBytes = 1_000_000, timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(
      u,
      {
        method,
        headers: { 'user-agent': config.scanner.userAgent, accept: '*/*', ...headers },
        lookup: guardedLookup,
        timeout: timeoutMs,
        // Certificate problems are reported as findings, so the page is still read.
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size <= maxBytes) chunks.push(c);
          else res.destroy();
        });
        const done = () =>
          resolve({
            url,
            status: res.statusCode,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: Buffer.concat(chunks).toString('utf8'),
            truncated: size > maxBytes,
          });
        res.on('end', done);
        res.on('close', done);
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(Object.assign(new Error(`No answer from ${u.host} within ${timeoutMs / 1000} seconds`), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

/**
 * GET a page on the target. Redirects are followed only while they stay on the same host,
 * because the person proved control of that host and nothing else.
 */
export async function fetchPage(url, { host, maxRedirects = 5, ...opts } = {}) {
  const chain = [];
  let current = url;
  for (let i = 0; i <= maxRedirects; i += 1) {
    const res = fetchOverride ? await fetchOverride(current, opts) : await requestOnce(current, opts);
    chain.push({ url: current, status: res.status });
    const location = res.headers?.location;
    if (res.status >= 300 && res.status < 400 && location) {
      const next = new URL(location, current);
      if (host && next.hostname.toLowerCase() !== host) {
        return { ...res, chain, offHostRedirect: next.href };
      }
      current = next.href;
      continue;
    }
    return { ...res, chain, finalUrl: current };
  }
  throw new Error('Too many redirects');
}

/* ---------- TLS ---------- */

/** Reads the certificate and connection details from the target's TLS handshake. */
export function tlsInfo(host, { port = 443, maxVersion, timeoutMs = 8000 } = {}) {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host,
      port,
      servername: host,
      rejectUnauthorized: false,
      lookup: guardedLookup,
      ...(maxVersion ? { maxVersion, minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' } : {}),
      timeout: timeoutMs,
    });
    const finish = (value) => {
      socket.destroy();
      resolve(value);
    };
    socket.on('secureConnect', () => {
      const cert = socket.getPeerCertificate();
      finish({
        ok: true,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher()?.name,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        subject: cert?.subject?.CN || null,
        issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
        validFrom: cert?.valid_from || null,
        validTo: cert?.valid_to || null,
        altNames: String(cert?.subjectaltname || '').split(',').map((s) => s.trim().replace(/^DNS:/, '')).filter(Boolean).slice(0, 20),
      });
    });
    socket.on('timeout', () => finish({ ok: false, error: 'timed out' }));
    socket.on('error', (err) => finish({ ok: false, error: err.code || err.message }));
  });
}
