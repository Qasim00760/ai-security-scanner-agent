// What the site's host lets the owner change. Fix advice that ignores this is useless:
// GitHub Pages, for example, gives no way to set response headers at all.
export function hostingNotes(recon) {
  const h = recon?.https?.headers || {};
  const server = String(h.server || '').toLowerCase();
  const via = `${h.via || ''} ${h['x-served-by'] || ''}`.toLowerCase();
  if (server.includes('github.com')) {
    return 'The site is hosted on GitHub Pages. GitHub Pages does not let the owner set HTTP response headers. Content-Security-Policy and Referrer-Policy can be set with a <meta> tag in the HTML head, but Strict-Transport-Security, X-Frame-Options, frame-ancestors, X-Content-Type-Options and Permissions-Policy cannot. For those, the realistic options are putting a proxy such as Cloudflare in front of the site (Transform Rules can add headers), or moving the site to a host that supports headers, such as Netlify (a _headers file) or Vercel (headers in vercel.json).';
  }
  if (server.includes('netlify')) return 'The site is hosted on Netlify. Response headers are set in a _headers file in the publish folder or in netlify.toml under [[headers]].';
  if (server.includes('vercel')) return 'The site is hosted on Vercel. Response headers are set in vercel.json under "headers", or in next.config.js for Next.js projects.';
  if (server.includes('cloudflare')) return 'The site is served through Cloudflare. Response headers can be added with Cloudflare Transform Rules (Rules > Transform Rules > Modify Response Header), or at the origin server.';
  if (server.includes('nginx')) return 'The site runs on nginx. Response headers are set with add_header lines in the server block, with "always" so they also apply to error pages.';
  if (server.includes('apache')) return 'The site runs on Apache. Response headers are set with Header always set lines in the site configuration or .htaccess (mod_headers).';
  if (via.includes('varnish') || via.includes('fastly')) return 'The site is served through a Fastly or Varnish cache. Headers are usually added at the origin server or in the CDN configuration.';
  return '';
}
