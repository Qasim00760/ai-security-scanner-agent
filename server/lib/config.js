// Reads settings from environment variables. Nothing secret is ever sent to the browser.
// Values are trimmed, because a pasted key often carries a stray space or line break.
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const env = Object.fromEntries(Object.entries(process.env).map(([k, v]) => [k, typeof v === 'string' ? v.trim() : v]));
const num = (value, fallback) => (value !== undefined && value !== '' && !Number.isNaN(Number(value)) ? Number(value) : fallback);
const list = (value, fallback) => (value ? value.split(',').map((s) => s.trim()).filter(Boolean) : fallback);

// Models that the providers have shut down. If one is still set in the environment, it is skipped.
export const RETIRED_MODELS = new Set([
  'gemini-1.5-flash',
  'gemini-2.0-flash',
  'gemini-2.5-flash',
  'gemini-2.5-flash-lite',
  'gemini-2.5-pro',
  'llama-3.3-70b-versatile',
  'llama-3.1-8b-instant',
]);
const models = (value, fallback) => list(value, fallback).filter((m) => !RETIRED_MODELS.has(m));

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const config = {
  root,
  port: num(env.PORT, 8787),
  isVercel: Boolean(env.VERCEL),
  isTest: env.NODE_ENV === 'test',
  // One owner password unlocks the full scan list, sample reports and the daily limit.
  adminPassword: env.ADMIN_PASSWORD || '',

  supabase: {
    url: env.SUPABASE_URL || '',
    secretKey: env.SUPABASE_SECRET_KEY || '',
  },

  ai: {
    // "cloud" uses Gemini with Groq as fallback. "ollama" keeps scan data on your own machine.
    provider: env.LLM_PROVIDER === 'ollama' ? 'ollama' : 'cloud',
    geminiKey: env.GEMINI_API_KEY || '',
    groqKey: env.GROQ_API_KEY || '',
    groqModel: env.GROQ_MODEL && !RETIRED_MODELS.has(env.GROQ_MODEL) ? env.GROQ_MODEL : 'openai/gpt-oss-120b',
    ollamaUrl: (env.OLLAMA_URL || 'http://127.0.0.1:11434').replace(/\/$/, ''),
    ollamaModel: env.OLLAMA_MODEL || 'qwen3:14b',
    // Each agent gets a list of models, strongest first. The orchestrator directs the
    // whole assessment, so it gets the strongest reasoning models.
    models: {
      orchestrator: models(env.ORCHESTRATOR_MODELS, ['gemini-3.8-pro', 'gemini-3.8-flash', 'gemini-3.6-flash', 'gemini-3.5-flash-lite']),
      recon: models(env.RECON_MODELS, ['gemini-3.6-flash', 'gemini-3.5-flash-lite']),
      scanning: models(env.SCANNING_MODELS, ['gemini-3.6-flash', 'gemini-3.5-flash-lite']),
      triage: models(env.TRIAGE_MODELS, ['gemini-3.8-flash', 'gemini-3.6-flash', 'gemini-3.5-flash-lite']),
      reporting: models(env.REPORTING_MODELS, ['gemini-3.8-flash', 'gemini-3.6-flash', 'gemini-3.5-flash-lite']),
    },
  },

  scanner: {
    // Where Nuclei runs: "sandbox" (a Vercel Sandbox, the default online) or "local" (this computer).
    runner: ['local', 'sandbox'].includes(env.SCAN_RUNNER) ? env.SCAN_RUNNER : env.VERCEL ? 'sandbox' : 'local',
    nucleiPath: env.NUCLEI_PATH || 'nuclei',
    // Requests per second sent to the target. Kept low so a scan never puts load on a site.
    rateLimit: num(env.SCAN_RATE_LIMIT, 10),
    maxMinutes: num(env.SCAN_MAX_MINUTES, 20),
    userAgent: 'AI-Security-Scanner-Agent/1.0 (authorized assessment; non-intrusive checks only)',
  },

  // Only needed to use a Vercel Sandbox from outside Vercel.
  sandbox: { teamId: env.SANDBOX_TEAM_ID || '', projectId: env.SANDBOX_PROJECT_ID || '', token: env.SANDBOX_TOKEN || '' },

  // A serverless function can only write to /tmp. Online, Supabase keeps the data.
  dataDir: path.resolve(root, env.DATA_DIR || (env.VERCEL ? '/tmp/ss-data' : 'data')),
  workDir: path.resolve(root, env.WORK_DIR || (env.VERCEL ? '/tmp/ss-work' : 'data/work')),

  // Lets the automated tests scan a test server on this machine. Never set this online.
  allowPrivateTargets: env.ALLOW_PRIVATE_TARGETS === '1' && !env.VERCEL,

  limits: {
    scansPerVisitorPerDay: num(env.DAILY_SCANS_PER_VISITOR, 5),
    scansPerDay: num(env.DAILY_SCANS_TOTAL, 20),
    verifyAttemptsPerHour: num(env.VERIFY_ATTEMPTS_PER_HOUR, 20),
    reviewRounds: num(env.MAX_REVIEW_ROUNDS, 1),
    verificationDays: num(env.VERIFICATION_DAYS, 30),
  },
};

export function connectionStatus() {
  return {
    database: Boolean(config.supabase.url && config.supabase.secretKey),
    model: config.ai.provider === 'ollama' ? 'ollama' : config.ai.geminiKey ? 'gemini' : config.ai.groqKey ? 'groq' : '',
    gemini: Boolean(config.ai.geminiKey),
    groq: Boolean(config.ai.groqKey),
    scanner: config.scanner.runner,
    ownerPassword: Boolean(config.adminPassword),
  };
}

export default config;
