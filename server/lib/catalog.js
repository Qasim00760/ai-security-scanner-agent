// The checks the scanning agent can choose from. Each group maps to Nuclei's community
// templates by tag. Every group only sends ordinary GET or HEAD requests and reads the answer;
// nothing here sends attack payloads, guesses passwords or changes data on the target.

export const CHECK_GROUPS = [
  {
    id: 'headers',
    name: 'Security headers and cookies',
    why: 'Missing browser protections are the most common finding on any site.',
    tags: ['headers', 'cookie', 'cors'],
    always: true,
  },
  {
    id: 'tls',
    name: 'TLS and certificate',
    why: 'Old protocols, weak ciphers or a bad certificate expose every visitor.',
    tags: ['ssl', 'tls'],
    protocol: 'ssl',
    always: true,
  },
  {
    id: 'exposures',
    name: 'Exposed files and data',
    why: 'Looks for configuration files, backups, logs and source control folders left public.',
    tags: ['exposure', 'config', 'backup', 'logs', 'git'],
  },
  {
    id: 'misconfig',
    name: 'Server and framework misconfiguration',
    why: 'Directory listings, debug pages and default files that should not be public.',
    tags: ['misconfig'],
  },
  {
    id: 'panels',
    name: 'Public admin and login panels',
    why: 'Admin pages that anyone can reach are a common starting point for attackers.',
    tags: ['panel'],
  },
  {
    id: 'takeover',
    name: 'Subdomain takeover',
    why: 'A DNS record that points to a deleted hosting account can be claimed by someone else.',
    tags: ['takeover'],
  },
  {
    id: 'tech',
    name: 'Technology fingerprints',
    why: 'Confirms the software and versions in use, so known issues can be matched to them.',
    tags: ['tech'],
  },
  {
    id: 'known_cves',
    name: 'Known issues for the detected software',
    why: 'Published vulnerabilities (CVEs) for the exact software found during reconnaissance.',
    tags: ['cve'],
    needsTech: true,
  },
];

// Templates with these tags send attack payloads, try passwords, or could change or slow
// down the target. They are never run, whatever any agent chooses.
export const DENIED_TAGS = [
  'intrusive', 'dos', 'fuzz', 'fuzzing', 'bruteforce', 'brute-force', 'default-login', 'sqli', 'xss',
  'rce', 'lfi', 'rfi', 'ssrf', 'ssti', 'injection', 'oast', 'traversal', 'xxe', 'file-upload',
  'auth-bypass', 'deserialization', 'redirect', 'crlf', 'cmdi', 'race', 'csrf',
];

// Template kinds that are never loaded: browser automation, code execution, raw network ports
// and local files have no place in a non-intrusive website check.
export const ALLOWED_PROTOCOLS = ['http', 'ssl'];

/** Nuclei tags for technologies the reconnaissance agent found, limited to simple names. */
export function techTag(name) {
  const tag = String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
  return tag.length >= 3 && tag.length <= 30 ? tag : null;
}

/**
 * Builds the Nuclei command for the chosen groups.
 * Groups are joined with a template condition; the deny list is applied on top of it.
 */
export function nucleiArgs({ url, groups, techTags = [], outFile, statsFile, rateLimit, userAgent }) {
  const chosen = CHECK_GROUPS.filter((g) => groups.includes(g.id));
  const parts = [];
  for (const g of chosen) {
    if (g.needsTech) {
      const tech = techTags.map(techTag).filter(Boolean);
      if (!tech.length) continue;
      parts.push(`(contains(tags,'cve') && (${tech.map((t) => `contains(tags,'${t}')`).join(' || ')}))`);
    } else {
      parts.push(`(${g.tags.map((t) => `contains(tags,'${t}')`).join(' || ')})`);
    }
  }
  const args = [
    '-u', url,
    '-pt', ALLOWED_PROTOCOLS.join(','),
    '-tc', parts.join(' || ') || "contains(tags,'headers')",
    '-etags', DENIED_TAGS.join(','),
    '-jsonl', '-o', outFile,
    '-silent', '-nc', '-duc',
    // No out-of-band callbacks to third-party servers.
    '-ni',
    '-rl', String(rateLimit), '-c', '5', '-bs', '5',
    '-timeout', '8', '-retries', '1', '-mhe', '20',
    // Follow redirects only while they stay on the same host.
    '-fhr', '-mr', '3',
    '-H', `User-Agent: ${userAgent}`,
  ];
  if (statsFile) args.push('-stats', '-sj', '-si', '5');
  return args;
}

/** Same rules, for re-running a few templates when triage needs a closer look. */
export function nucleiConfirmArgs({ url, templateIds, outFile, rateLimit, userAgent }) {
  return [
    '-u', url,
    '-pt', ALLOWED_PROTOCOLS.join(','),
    '-id', templateIds.join(','),
    '-etags', DENIED_TAGS.join(','),
    '-jsonl', '-o', outFile,
    '-silent', '-nc', '-duc', '-ni',
    '-rl', String(Math.min(rateLimit, 5)), '-c', '2',
    '-timeout', '8', '-retries', '1', '-fhr', '-mr', '3',
    '-H', `User-Agent: ${userAgent}`,
  ];
}

/** Turns one Nuclei JSONL line into the app's finding shape. */
export function fromNuclei(line) {
  const info = line.info || {};
  return {
    source: 'nuclei',
    templateId: line['template-id'] || line.templateID,
    title: info.name || line['template-id'],
    toolSeverity: String(info.severity || 'unknown').toLowerCase(),
    description: info.description || '',
    remediation: info.remediation || '',
    references: (Array.isArray(info.reference) ? info.reference : info.reference ? [info.reference] : []).slice(0, 5),
    tags: info.tags ? (Array.isArray(info.tags) ? info.tags : String(info.tags).split(',')) : [],
    classification: info.classification || null,
    matchedAt: line['matched-at'] || line.host,
    matcher: line['matcher-name'] || null,
    extracted: (line['extracted-results'] || []).slice(0, 5),
    type: line.type,
  };
}
