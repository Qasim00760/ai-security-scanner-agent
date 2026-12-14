// Runs Nuclei in a Vercel Sandbox: a private Linux microVM that exists only for one scan.
// The app's own serverless functions cannot run programs, so the scanner lives here.
// Before the scan starts, the sandbox firewall is set so it can reach the verified host and
// nothing else, which keeps every request in scope even if a template misbehaves.
import { Sandbox } from '@vercel/sandbox';
import config from '../config.js';
import { commandLine, lastProgress } from './shell.js';

// The scan folder sits inside the sandbox's own working directory, which depends on the image.
const dirOf = (sbx) => `${(sbx.cwd || '/vercel/sandbox').replace(/\/$/, '')}/scan`;
const PRIVATE_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10'];

function credentials() {
  // On Vercel the SDK signs in with the project's OIDC token by itself.
  const { teamId, projectId, token } = config.sandbox;
  return teamId && projectId && token ? { teamId, projectId, token } : {};
}

const nameOf = (scan) => `ss-${scan.id}`.slice(0, 60);

async function open(scan, { create = false } = {}) {
  const params = {
    name: nameOf(scan),
    resources: { vcpus: 2 },
    timeout: (config.scanner.maxMinutes + 15) * 60 * 1000,
    ...credentials(),
  };
  if (!create) return Sandbox.get(params);
  try {
    return await Sandbox.getOrCreate({ ...params, region: 'sin1' });
  } catch (err) {
    if (!/region/i.test(err.message)) throw err;
    return Sandbox.getOrCreate(params);
  }
}

async function sh(sbx, script, timeoutMs = 120_000) {
  const done = await sbx.runCommand({ cmd: 'sh', args: ['-c', script], env: { HOME: dirOf(sbx) }, signal: AbortSignal.timeout(timeoutMs) });
  const out = (await done.stdout()) + (await done.stderr());
  return { code: done.exitCode, out };
}

// Downloads the newest Nuclei release from its official GitHub page and the community templates.
const setup = (DIR) => `set -e
mkdir -p ${DIR} && cd ${DIR}
if [ ! -x ./nuclei ]; then
  case "$(uname -m)" in x86_64) A=amd64;; aarch64) A=arm64;; *) A=amd64;; esac
  TAG=$(curl -sI https://github.com/projectdiscovery/nuclei/releases/latest | grep -i '^location:' | sed 's#.*/tag/##' | tr -d '\\r\\n')
  VER=\${TAG#v}
  curl -sSL -o nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/\${TAG}/nuclei_\${VER}_linux_\${A}.zip"
  command -v unzip >/dev/null 2>&1 || sudo dnf install -y -q unzip >/dev/null 2>&1 || true
  if command -v unzip >/dev/null 2>&1; then unzip -o -q nuclei.zip nuclei; else python3 -c "import zipfile; zipfile.ZipFile('nuclei.zip').extract('nuclei')"; fi
  rm -f nuclei.zip && chmod +x nuclei
fi
./nuclei -version 2>&1 | grep -io 'version.*' | head -1
./nuclei -ut -silent >/dev/null 2>&1 || ./nuclei -ut >/dev/null 2>&1 || true
# Nuclei asks public DNS servers directly by default; the firewall only allows the sandbox's own resolver.
awk '/^nameserver/{print $2}' /etc/resolv.conf > ${DIR}/resolvers.txt
ls -d ${DIR}/nuclei-templates >/dev/null 2>&1 && echo templates-ok`;

export const sandboxRunner = {
  name: 'sandbox',
  label: 'a Vercel Sandbox',

  async prepare(scan) {
    const sbx = await open(scan, { create: true });
    const { code, out } = await sh(sbx, setup(dirOf(sbx)), 200_000);
    if (code !== 0 || !/templates-ok/.test(out)) throw new Error(`Nuclei could not be installed in the sandbox (folder ${dirOf(sbx)}): ${out.slice(-300)}`);
    return { version: (out.match(/version[^\n]*/i) || ['Nuclei'])[0].trim(), where: 'Vercel Sandbox' };
  },

  async start(scan, args) {
    const sbx = await open(scan);
    // From here on the sandbox can reach the verified host only.
    await sbx.updateNetworkPolicy({ allow: [scan.host], subnets: { deny: PRIVATE_CIDRS } });
    const DIR = dirOf(sbx);
    await sh(sbx, `cd ${DIR} && rm -f out.jsonl stats.log exit.code nuclei.log`, 20_000);
    const hasResolvers = (await sbx.readFileToBuffer({ path: `${DIR}/resolvers.txt` }).catch(() => null))?.toString().trim();
    const resolverArgs = hasResolvers ? ['-r', 'resolvers.txt', '-sr'] : ['-sr'];
    // Detached: the scan keeps running after this request ends, and later requests read its files.
    const cmd = await sbx.runCommand({
      cmd: 'sh',
      args: ['-c', `${commandLine('./nuclei', [...args, ...resolverArgs])} > nuclei.log 2> stats.log; echo $? > exit.code`],
      cwd: DIR,
      env: { HOME: DIR },
      detached: true,
    });
    return { startedAt: new Date().toISOString(), commandId: cmd.cmdId };
  },

  async poll(scan) {
    const sbx = await open(scan);
    const DIR = dirOf(sbx);
    const read = async (f) => (await sbx.readFileToBuffer({ path: `${DIR}/${f}` }).catch(() => null))?.toString('utf8') ?? null;
    const exit = await read('exit.code');
    const stats = await read('stats.log');
    const log = `${(await read('nuclei.log')) || ''}\n${stats || ''}`.split('\n').filter((l) => l.trim() && !l.startsWith('{')).slice(-8).join('\n');
    return { done: exit !== null, exitCode: exit === null ? null : Number(exit.trim()), progress: lastProgress(stats), log: log.slice(-1500) };
  },

  async results(scan) {
    const sbx = await open(scan);
    return (await sbx.readFileToBuffer({ path: `${dirOf(sbx)}/out.jsonl` }).catch(() => null))?.toString('utf8') || '';
  },

  async confirm(scan, args) {
    const sbx = await open(scan);
    const DIR = dirOf(sbx);
    await sh(sbx, `cd ${DIR} && rm -f confirm.jsonl && ${commandLine('./nuclei', [...args, '-r', 'resolvers.txt', '-sr'])} > /dev/null 2>&1; true`, 150_000);
    return (await sbx.readFileToBuffer({ path: `${DIR}/confirm.jsonl` }).catch(() => null))?.toString('utf8') || '';
  },

  async cleanup(scan) {
    const sbx = await open(scan).catch(() => null);
    if (sbx) await sbx.stop().catch(() => {});
  },
};
