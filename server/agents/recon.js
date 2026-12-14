// Reconnaissance agent. Collects public information about the verified host: DNS records,
// how the site answers over http and https, its response headers and cookies, its TLS
// certificate, and the technology it runs on (Wappalyzer rules). Then it decides what is
// worth passing to the scanning agent, instead of handing over everything it saw.
import wappalyzer from 'simple-wappalyzer';
import { lookup, txtRecords, fetchPage, tlsInfo, publicAddresses } from '../lib/net.js';
import { ask } from '../lib/llm.js';
import { PLAIN_STYLE, SAFETY_RULES, compact, clip } from './shared.js';

const safe = async (fn, fallback) => {
  try {
    return await fn();
  } catch (err) {
    return { ...fallback, error: err.message };
  }
};

function cookieList(setCookie) {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return list.slice(0, 20).map((raw) => {
    const [pair, ...attrs] = raw.split(';').map((s) => s.trim());
    const lower = attrs.map((a) => a.toLowerCase());
    const sameSite = lower.find((a) => a.startsWith('samesite='));
    return {
      name: pair.split('=')[0],
      secure: lower.includes('secure'),
      httpOnly: lower.includes('httponly'),
      sameSite: sameSite ? sameSite.split('=')[1] : null,
    };
  });
}

function pageFacts(html) {
  const title = (html.match(/<title[^>]*>([^<]{0,200})/i) || [])[1]?.trim() || null;
  const generator = (html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i) || [])[1] || null;
  const insecure = [...html.matchAll(/<(?:script|link|iframe|img)[^>]+(?:src|href)=["'](http:\/\/[^"']+)/gi)].map((m) => m[1]).slice(0, 10);
  return {
    title,
    generator,
    forms: (html.match(/<form\b/gi) || []).length,
    passwordFields: (html.match(/type=["']password["']/gi) || []).length,
    scripts: (html.match(/<script\b/gi) || []).length,
    insecureResources: insecure,
  };
}

/** Collects the raw facts. Every request goes to the verified host only. */
export async function gather(scan) {
  const host = scan.host;
  const addresses = await publicAddresses(host);

  const [cname, mx, ns, caa, txt, dmarc] = await Promise.all([
    safe(() => lookup(host, 'CNAME'), []),
    safe(() => lookup(host, 'MX'), []),
    safe(() => lookup(host, 'NS'), []),
    safe(() => lookup(host, 'CAA'), []),
    safe(() => txtRecords(host), []),
    safe(() => txtRecords(`_dmarc.${host}`), []),
  ]);
  const arr = (v) => (Array.isArray(v) ? v : []);
  const dnsFacts = {
    addresses,
    cname: arr(cname),
    mx: arr(mx).map((m) => (typeof m === 'string' ? m : `${m.priority} ${m.exchange}`)),
    ns: arr(ns),
    caa: arr(caa).map((c) => {
      if (typeof c === 'string') return c;
      const tag = Object.keys(c).find((k) => k !== 'critical');
      return `${tag} ${c[tag]}`;
    }),
    spf: arr(txt).filter((t) => /^v=spf1/i.test(t)),
    dmarc: arr(dmarc).filter((t) => /^v=DMARC1/i.test(t)),
    // Our own verification record is not interesting to anyone else.
    otherTxt: arr(txt).filter((t) => !/^v=spf1|ai-security-scanner-verification=/i.test(t)).map((t) => clip(t, 80)).slice(0, 8),
  };

  const https = await safe(() => fetchPage(scan.url, { host, maxBytes: 1_500_000 }), { status: null });
  const httpCheck = scan.url.startsWith('https://')
    ? await safe(async () => {
        const res = await fetchPage(`http://${host}/`, { host, maxRedirects: 0, maxBytes: 20_000 });
        const location = res.headers?.location || res.offHostRedirect || null;
        return { status: res.status, location, redirectsToHttps: Boolean(location && /^https:\/\//i.test(new URL(location, `http://${host}/`).href)) };
      }, { status: null })
    : { status: null, skipped: true };

  const tls = scan.url.startsWith('https://') ? await tlsInfo(host) : { ok: false, error: 'site uses http only' };
  const legacy = scan.url.startsWith('https://') ? await tlsInfo(host, { maxVersion: 'TLSv1.1' }) : null;

  const [robots, securityTxt] = await Promise.all([
    safe(() => fetchPage(`${scan.url}robots.txt`, { host, maxBytes: 20_000 }), { status: null }),
    safe(() => fetchPage(`${scan.url}.well-known/security.txt`, { host, maxBytes: 20_000 }), { status: null }),
  ]);

  const headers = https.headers || {};
  let technologies = [];
  if (https.body) {
    technologies = await safe(
      async () =>
        (await wappalyzer({ url: https.finalUrl || scan.url, html: https.body, statusCode: https.status, headers })).map((t) => ({
          name: t.name,
          version: t.version || null,
          categories: (t.categories || []).map((c) => c.name),
          confidence: t.confidence,
        })),
      [],
    );
    if (!Array.isArray(technologies)) technologies = [];
  }

  const looksLikeText = (r) => r.status === 200 && !/<html/i.test(r.body || '');
  return {
    collectedAt: new Date().toISOString(),
    dns: dnsFacts,
    https: {
      status: https.status ?? null,
      error: https.error || null,
      finalUrl: https.finalUrl || null,
      redirects: (https.chain || []).map((c) => `${c.status} ${c.url}`),
      offHostRedirect: https.offHostRedirect || null,
      headers: Object.fromEntries(Object.entries(headers).filter(([k]) => k !== 'set-cookie').map(([k, v]) => [k, clip(Array.isArray(v) ? v.join(', ') : v, 400)])),
      cookies: cookieList(headers['set-cookie']),
      page: https.body ? pageFacts(https.body) : null,
    },
    http: httpCheck,
    tls: { ...tls, legacyAccepted: legacy?.ok ? legacy.protocol : false, legacyError: legacy?.ok ? null : legacy?.error || null },
    robots: looksLikeText(robots) ? clip(robots.body, 1500) : null,
    securityTxt: looksLikeText(securityTxt) && /contact:/i.test(securityTxt.body) ? clip(securityTxt.body, 600) : null,
    technologies: technologies.slice(0, 30),
  };
}

const SYSTEM = `You are the reconnaissance agent in a website security assessment team.
${SAFETY_RULES}
You receive raw public facts about one website. Decide what is worth passing on to the scanning agent.
Keep facts that change which checks make sense or how serious a finding could be: the software and versions in use,
login or admin areas, how the site is hosted, email records, TLS state, anything unusual in the headers.
Drop facts that are only noise. Do not invent facts that are not in the data.
${PLAIN_STYLE}
Reply with JSON:
{
  "summary": "2 to 3 sentences on what this site is and how it is built",
  "hosting": "where and how it is hosted, from the evidence",
  "technologies": [{"name": "", "version": "or null", "why_it_matters": "one sentence"}],
  "worth_checking": [{"area": "short name", "reason": "one sentence tied to the evidence"}],
  "not_worth_checking": [{"area": "short name", "reason": "one sentence"}],
  "notes": ["anything the triage agent should keep in mind, such as a CDN in front of the site"]
}`;

/** Asks the model to filter the raw facts into a brief for the scanning agent. */
export async function brief(scan, raw, instruction) {
  const user = `Website: ${scan.url}
Raw reconnaissance data:
${compact(raw, { maxString: 400, maxItems: 30 })}
${instruction ? `\nThe orchestrator sent your last brief back with this instruction: ${instruction}` : ''}`;
  const { data, model } = await ask({ role: 'recon', task: 'recon brief', system: SYSTEM, user });
  const list = (v) => (Array.isArray(v) ? v : []);
  return {
    model,
    brief: {
      summary: String(data.summary || ''),
      hosting: String(data.hosting || ''),
      technologies: list(data.technologies).slice(0, 15).map((t) => ({ name: String(t.name || ''), version: t.version ? String(t.version) : null, why_it_matters: String(t.why_it_matters || '') })),
      worth_checking: list(data.worth_checking).slice(0, 10),
      not_worth_checking: list(data.not_worth_checking).slice(0, 10),
      notes: list(data.notes).map(String).slice(0, 8),
    },
  };
}
