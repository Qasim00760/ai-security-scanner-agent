// Runs Nuclei on this computer, for development. Install it first:
// https://docs.projectdiscovery.io/tools/nuclei/install
import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFile } from 'node:child_process';
import config from '../config.js';
import { lastProgress } from './shell.js';

const dirOf = (scan) => path.join(config.workDir, scan.id);
const bin = () => config.scanner.nucleiPath;

function run(args, { cwd, timeoutMs }) {
  return new Promise((resolve) => {
    execFile(bin(), args, { cwd, timeout: timeoutMs }, (err, stdout, stderr) => resolve({ code: err ? err.code || 1 : 0, out: `${stdout}${stderr}` }));
  });
}

export const localRunner = {
  name: 'local',
  label: 'this computer',

  async prepare(scan) {
    fs.mkdirSync(dirOf(scan), { recursive: true });
    const { code, out } = await run(['-version'], { cwd: dirOf(scan), timeoutMs: 20_000 });
    if (code === 'ENOENT' || /ENOENT/.test(out)) throw new Error('Nuclei is not installed on this computer. Install it, or set SCAN_RUNNER=sandbox.');
    return { version: (out.match(/version[^\n]*/i) || ['Nuclei'])[0].trim(), where: 'this computer' };
  },

  async start(scan, args) {
    const dir = dirOf(scan);
    for (const f of ['out.jsonl', 'stats.log', 'exit.code']) fs.rmSync(path.join(dir, f), { force: true });
    const stats = fs.openSync(path.join(dir, 'stats.log'), 'w');
    const child = spawn(bin(), args, { cwd: dir, stdio: ['ignore', 'ignore', stats], detached: true });
    child.on('exit', (code) => fs.writeFileSync(path.join(dir, 'exit.code'), String(code ?? 1)));
    child.on('error', () => fs.writeFileSync(path.join(dir, 'exit.code'), '127'));
    child.unref();
    return { startedAt: new Date().toISOString(), pid: child.pid };
  },

  async poll(scan) {
    const dir = dirOf(scan);
    const read = (f) => (fs.existsSync(path.join(dir, f)) ? fs.readFileSync(path.join(dir, f), 'utf8') : null);
    const exit = read('exit.code');
    return { done: exit !== null, exitCode: exit === null ? null : Number(exit), progress: lastProgress(read('stats.log')), log: '' };
  },

  async results(scan) {
    const f = path.join(dirOf(scan), 'out.jsonl');
    return fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
  },

  async confirm(scan, args) {
    await run(args, { cwd: dirOf(scan), timeoutMs: 150_000 });
    const f = path.join(dirOf(scan), 'confirm.jsonl');
    return fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
  },

  async cleanup() {},
};
