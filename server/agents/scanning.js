// Vulnerability scanning agent. Chooses which established checks make sense for this target,
// runs Nuclei with its community templates in an isolated sandbox, and runs a small set of
// header, cookie, TLS and email record checks based on the OWASP Secure Headers Project and
// Mozilla's web security guidelines. It does not write exploit code or send attack payloads.
import { ask } from '../lib/llm.js';
import { CHECK_GROUPS, techTag } from '../lib/catalog.js';
import { SAFETY_RULES, compact } from './shared.js';

const SYSTEM = `You are the vulnerability scanning agent in a website security assessment team.
${SAFETY_RULES}
You choose which groups of established, non-intrusive checks to run against one verified website,
based on the reconnaissance brief. Choose groups that fit this site; skip groups that cannot apply,
and say why. Do not run every group blindly.
For the "known_cves" group, list only technology names from the brief, as short lowercase tags
(for example "wordpress", "nginx", "jquery"), and only when a version or product was actually detected.
Reply with JSON:
{
  "groups": [{"id": "group id", "reason": "one sentence tied to the brief"}],
  "skipped": [{"id": "group id", "reason": "one sentence"}],
  "tech_tags": ["lowercase tags for known_cves"]
}`;

export async function choose(scan, instruction) {
  const catalog = CHECK_GROUPS.map((g) => ({ id: g.id, name: g.name, purpose: g.why, always: Boolean(g.always) }));
  const user = `Website: ${scan.url}
Reconnaissance brief:
${compact(scan.recon_brief, { maxString: 300 })}
Detected technologies (Wappalyzer): ${compact((scan.recon?.technologies || []).map((t) => `${t.name}${t.version ? ` ${t.version}` : ''}`))}
Available check groups (groups marked always run on every site):
${JSON.stringify(catalog)}
${instruction ? `\nThe orchestrator sent your last choice back with this instruction: ${instruction}` : ''}`;
  const { data, model } = await ask({ role: 'scanning', task: 'choose checks', system: SYSTEM, user });

  // The model suggests; these rules decide.
  const known = new Map(CHECK_GROUPS.map((g) => [g.id, g]));
  const picked = new Map();
  for (const g of CHECK_GROUPS.filter((x) => x.always)) picked.set(g.id, 'Runs on every site.');
  for (const g of Array.isArray(data.groups) ? data.groups : []) {
    const id = String(g?.id || '');
    if (known.has(id) && !picked.has(id)) picked.set(id, String(g.reason || ''));
    else if (known.has(id) && g.reason) picked.set(id, String(g.reason));
  }
  const detected = new Set(
    [...(scan.recon?.technologies || []).map((t) => t.name), ...(scan.recon_brief?.technologies || []).map((t) => t.name)].map(techTag).filter(Boolean),
  );
  const techTags = (Array.isArray(data.tech_tags) ? data.tech_tags : []).map(techTag).filter((t) => t && detected.has(t)).slice(0, 8);
  if (picked.has('known_cves') && !techTags.length) picked.delete('known_cves');

  const skipped = CHECK_GROUPS.filter((g) => !picked.has(g.id)).map((g) => ({
    id: g.id,
    name: g.name,
    reason: String((data.skipped || []).find((s) => s?.id === g.id)?.reason || (g.needsTech ? 'No software with a matching name and version was detected.' : 'Not chosen for this site.')),
  }));
  return {
    model,
    checks: {
      groups: [...picked.entries()].map(([id, reason]) => ({ id, name: known.get(id).name, reason })),
      skipped,
      techTags,
    },
  };
}

/* ---------- Header, cookie, TLS and email record checks ---------- */

const REF = {
  headers: 'https://owasp.org/www-project-secure-headers/',
  hsts: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
  csp: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
  frame: 'https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html',
  cookies: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#restrict_access_to_cookies',
  tls: 'https://wiki.mozilla.org/Security/Server_Side_TLS',
  spf: 'https://www.cloudflare.com/learning/dns/dns-records/dns-spf-record/',
  dmarc: 'https://www.cloudflare.com/learning/dns/dns-records/dns-dmarc-record/',
  securityTxt: 'https://securitytxt.org/',
  caa: 'https://letsencrypt.org/docs/caa/',
};

/**
 * Runs the built-in checks on the facts the reconnaissance agent already collected,
 * so they add no extra requests to the target.
 */
export function baselineChecks(scan) {
  const r = scan.recon || {};
  const out = [];
  const add = (f) => out.push({ source: 'baseline', toolSeverity: 'n/a', references: [], ...f });
  const h = r.https?.headers || {};
  const https = scan.url.startsWith('https://');
  const page = r.https?.status && r.https.status < 500;

  if (https && r.http?.status && !r.http.skipped && !r.http.redirectsToHttps) {
    add({ checkId: 'http-no-redirect', title: 'Plain http does not redirect to https', evidence: `http://${scan.host}/ answered ${r.http.status}${r.http.location ? ` and points to ${r.http.location}` : ' without a redirect to https'}.`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N', references: [REF.hsts] });
  }
  if (page && https) {
    const hsts = h['strict-transport-security'];
    const maxAge = Number((String(hsts || '').match(/max-age=(\d+)/i) || [])[1] || 0);
    if (!hsts) add({ checkId: 'hsts-missing', title: 'Strict-Transport-Security header is missing', evidence: 'The home page response has no Strict-Transport-Security header.', vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.hsts, REF.headers] });
    else if (maxAge < 15552000) add({ checkId: 'hsts-short', title: 'Strict-Transport-Security max-age is short', evidence: `Strict-Transport-Security: ${hsts}`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.hsts] });
  }
  if (page) {
    const csp = String(h['content-security-policy'] || '');
    if (!csp) add({ checkId: 'csp-missing', title: 'Content-Security-Policy header is missing', evidence: 'The home page response has no Content-Security-Policy header.', vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.csp, REF.headers] });
    else if (/script-src[^;]*'unsafe-inline'/.test(csp) || (!/script-src/.test(csp) && /default-src[^;]*'unsafe-inline'/.test(csp))) add({ checkId: 'csp-unsafe-inline', title: "Content-Security-Policy allows inline scripts ('unsafe-inline')", evidence: `Content-Security-Policy: ${csp.slice(0, 300)}`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.csp] });
    if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp)) add({ checkId: 'clickjacking', title: 'Page can be embedded in other sites (no clickjacking protection)', evidence: 'No X-Frame-Options header and no frame-ancestors rule in a Content-Security-Policy.', vector: 'AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N', references: [REF.frame] });
    if (String(h['x-content-type-options'] || '').toLowerCase() !== 'nosniff') add({ checkId: 'nosniff-missing', title: 'X-Content-Type-Options: nosniff is missing', evidence: `X-Content-Type-Options: ${h['x-content-type-options'] || '(not set)'}`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N', references: [REF.headers] });
    if (!h['referrer-policy']) add({ checkId: 'referrer-policy-missing', title: 'Referrer-Policy header is missing', evidence: 'No Referrer-Policy header. Browsers fall back to strict-origin-when-cross-origin.', vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', references: [REF.headers] });
    if (!h['permissions-policy']) add({ checkId: 'permissions-policy-missing', title: 'Permissions-Policy header is missing', evidence: 'No Permissions-Policy header.', vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', references: [REF.headers] });
    const server = String(h.server || '');
    const powered = String(h['x-powered-by'] || '');
    if (/\d/.test(server) || powered) add({ checkId: 'version-disclosure', title: 'Server software version is shown in response headers', evidence: [server && `Server: ${server}`, powered && `X-Powered-By: ${powered}`].filter(Boolean).join('; '), vector: 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N', references: [REF.headers] });
    if (h['access-control-allow-origin'] === '*' && String(h['access-control-allow-credentials']).toLowerCase() === 'true') add({ checkId: 'cors-wildcard-credentials', title: 'CORS allows any origin together with credentials', evidence: 'Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true', vector: 'AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.headers] });
    for (const c of r.https?.cookies || []) {
      const missing = [https && !c.secure && 'Secure', !c.httpOnly && 'HttpOnly', !c.sameSite && 'SameSite'].filter(Boolean);
      if (missing.length) add({ checkId: `cookie-flags:${c.name}`, title: `Cookie "${c.name}" is missing ${missing.join(', ')}`, evidence: `Set-Cookie for ${c.name} has no ${missing.join(', ')} attribute.`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.cookies] });
    }
    const mixed = r.https?.page?.insecureResources || [];
    if (https && mixed.length) add({ checkId: 'mixed-content', title: 'Page loads resources over plain http', evidence: `Examples: ${mixed.slice(0, 3).join(', ')}`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N', references: [REF.csp] });
  }

  if (https && r.tls) {
    const t = r.tls;
    if (t.ok) {
      const days = t.validTo ? Math.floor((new Date(t.validTo) - Date.now()) / 86_400_000) : null;
      if (days !== null && days < 0) add({ checkId: 'cert-expired', title: 'TLS certificate has expired', evidence: `Certificate valid until ${t.validTo}.`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N', references: [REF.tls] });
      else if (days !== null && days < 14) add({ checkId: 'cert-expiring', title: `TLS certificate expires in ${days} days`, evidence: `Certificate valid until ${t.validTo}.`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', references: [REF.tls] });
      if (!t.authorized && t.authorizationError && days !== null && days >= 0) add({ checkId: 'cert-untrusted', title: 'TLS certificate is not trusted by browsers', evidence: `Certificate check failed: ${t.authorizationError}.`, vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N', references: [REF.tls] });
      if (t.legacyAccepted) add({ checkId: 'legacy-tls', title: `Server still accepts ${t.legacyAccepted}`, evidence: `A connection limited to TLS 1.1 or older succeeded with ${t.legacyAccepted}.`, vector: 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N', references: [REF.tls] });
    }
  }

  const d = r.dns || {};
  if (d.mx?.length || d.spf?.length || d.dmarc?.length) {
    if (!d.spf?.length) add({ checkId: 'spf-missing', title: 'No SPF record for email sent from this domain', evidence: `${scan.host} receives email (MX records found) but has no SPF record.`, vector: 'AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N', references: [REF.spf] });
    else if (/[+?]all\b/i.test(d.spf[0])) add({ checkId: 'spf-permissive', title: 'SPF record allows any server to send mail', evidence: d.spf[0], vector: 'AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N', references: [REF.spf] });
    if (!d.dmarc?.length) add({ checkId: 'dmarc-missing', title: 'No DMARC record for this domain', evidence: `_dmarc.${scan.host} has no DMARC record.`, vector: 'AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N', references: [REF.dmarc] });
    else if (/p=none/i.test(d.dmarc[0])) add({ checkId: 'dmarc-none', title: 'DMARC policy is set to monitor only (p=none)', evidence: d.dmarc[0], vector: 'AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N', references: [REF.dmarc] });
  }
  if (!d.caa?.length && !d.cname?.length) add({ checkId: 'caa-missing', title: 'No CAA record limits who can issue certificates', evidence: `${scan.host} has no CAA record.`, vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', references: [REF.caa] });
  if (!r.securityTxt) add({ checkId: 'security-txt-missing', title: 'No security.txt contact file', evidence: `${scan.url}.well-known/security.txt was not found.`, vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', references: [REF.securityTxt] });
  return out;
}
