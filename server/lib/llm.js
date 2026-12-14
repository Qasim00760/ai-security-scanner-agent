// Language model access. Each agent has its own list of Gemini models, strongest first,
// and Groq's open model is the last fallback. With LLM_PROVIDER=ollama every agent runs on a
// local model instead, so scan results never leave your machine. Tests swap all of it for a
// scripted model.
import { GoogleGenAI } from '@google/genai';
import Groq from 'groq-sdk';
import { jsonrepair } from 'jsonrepair';
import config from './config.js';

const cloud = config.ai.provider === 'cloud';
const gemini = cloud && config.ai.geminiKey ? new GoogleGenAI({ apiKey: config.ai.geminiKey }) : null;
const groq = cloud && config.ai.groqKey ? new Groq({ apiKey: config.ai.groqKey, timeout: 120_000, maxRetries: 1 }) : null;

let testModel = null;
/** Tests call setTestModel(fn). fn receives { role, task, system, user, json } and returns an object or text. */
export function setTestModel(fn) {
  testModel = fn;
}

const unavailable = new Set();
const slowUntil = new Map();
const SLOW_PAUSE = 10 * 60_000;
// One step must finish inside the 300 second function limit, so a chain shares this budget.
const STEP_BUDGET = 200_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function kind(err) {
  const status = err?.status || err?.code;
  const text = String(err?.message || err);
  if (status === 429 || /429|rate limit|quota|RESOURCE_EXHAUSTED/i.test(text)) return 'limit';
  if (status === 404 || /not found|is not supported|NOT_FOUND|PERMISSION_DENIED|not available/i.test(text)) return 'missing';
  if (status === 503 || status === 500 || /UNAVAILABLE|overloaded|INTERNAL/i.test(text)) return 'busy';
  if (err?.name === 'TimeoutError' || err?.name === 'AbortError' || /aborted|timed out|timeout/i.test(text)) return 'slow';
  return 'other';
}

function shortReason(provider, model, err) {
  const k = kind(err);
  if (k === 'limit') return `${model}: free tier limit reached for now`;
  if (k === 'missing') return `${model}: not offered on this account`;
  if (k === 'busy') return `${model}: busy`;
  if (k === 'slow') return `${model}: took too long`;
  return `${provider} ${model}: ${String(err?.message || err).split('\n')[0].slice(0, 160)}`;
}

export function parseJson(text) {
  const cleaned = String(text || '')
    .replace(/<think>[\s\S]*?<\/think>/g, '')
    .replace(/^\s*```(?:json)?\s*/i, '')
    .replace(/```\s*$/i, '')
    .trim();
  const start = cleaned.indexOf('{');
  const end = cleaned.lastIndexOf('}');
  const body = start >= 0 && end > start ? cleaned.slice(start, end + 1) : cleaned;
  try {
    return JSON.parse(body);
  } catch {
    try {
      return JSON.parse(jsonrepair(body));
    } catch {
      throw new Error('The model did not return valid JSON');
    }
  }
}

async function callGemini(model, { system, user, json, temperature, deadline }) {
  const ms = Math.min(90_000, deadline - Date.now());
  const res = await gemini.models.generateContent({
    model,
    contents: [{ role: 'user', parts: [{ text: user }] }],
    config: {
      systemInstruction: system,
      temperature,
      maxOutputTokens: 32000,
      abortSignal: AbortSignal.timeout(ms),
      ...(json ? { responseMimeType: 'application/json' } : {}),
    },
  });
  const text = res.text;
  if (!text) throw new Error('empty answer');
  return text;
}

async function callGroq({ system, user, json, temperature, thinking, deadline }) {
  const res = await groq.chat.completions.create(
    {
      model: config.ai.groqModel,
      temperature,
      max_completion_tokens: 16000,
      ...(config.ai.groqModel.startsWith('openai/gpt-oss') ? { reasoning_effort: thinking ? 'medium' : 'low', include_reasoning: false } : {}),
      ...(json ? { response_format: { type: 'json_object' } } : {}),
      messages: [
        { role: 'system', content: json ? `${system}\n\nReply with one JSON object only.` : system },
        { role: 'user', content: user },
      ],
    },
    { timeout: Math.max(5_000, deadline - Date.now()) },
  );
  return res.choices[0].message.content;
}

async function callOllama({ system, user, json, temperature, deadline }) {
  const res = await fetch(`${config.ai.ollamaUrl}/api/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(Math.max(5_000, deadline - Date.now())),
    body: JSON.stringify({
      model: config.ai.ollamaModel,
      stream: false,
      ...(json ? { format: 'json' } : {}),
      options: { temperature },
      messages: [
        { role: 'system', content: system },
        { role: 'user', content: user },
      ],
    }),
  });
  if (!res.ok) throw new Error(`Ollama answered ${res.status}: ${(await res.text()).slice(0, 160)}`);
  const body = await res.json();
  return body.message?.content || '';
}

/**
 * Ask the model chain for one agent.
 * @param {{role: 'orchestrator'|'recon'|'scanning'|'triage'|'reporting', task: string, system: string, user: string, json?: boolean, temperature?: number}} req
 * @returns {Promise<{data: any, model: string}>} data is parsed JSON when json is true, else text.
 */
export async function ask({ role, task, system, user, json = true, temperature = 0.3 }) {
  if (testModel) {
    const out = await testModel({ role, task, system, user, json });
    return { data: out, model: 'test-model' };
  }
  const deadline = Date.now() + STEP_BUDGET;
  const thinking = role === 'orchestrator' || role === 'triage';

  if (config.ai.provider === 'ollama') {
    const text = await callOllama({ system, user, json, temperature, deadline });
    return { data: json ? parseJson(text) : text, model: `ollama/${config.ai.ollamaModel}` };
  }
  if (!gemini && !groq) throw new Error('No language model key is set. Add GEMINI_API_KEY (and optionally GROQ_API_KEY).');

  const chain = [];
  if (gemini) for (const m of config.ai.models[role] || []) if (!unavailable.has(m)) chain.push({ provider: 'Gemini', model: m });
  if (groq) chain.push({ provider: 'Groq', model: config.ai.groqModel });

  const errors = [];
  const now = Date.now();
  const fast = chain.filter((s) => !(slowUntil.get(s.model) > now));
  for (const step of fast.length ? fast : chain) {
    if (deadline - Date.now() < 15_000) {
      errors.push('ran out of time for this step');
      break;
    }
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const opts = { system, user, json, temperature, thinking, task, deadline };
        const text = step.provider === 'Gemini' ? await callGemini(step.model, opts) : await callGroq(opts);
        return { data: json ? parseJson(text) : text, model: step.model };
      } catch (err) {
        const k = kind(err);
        if (k === 'missing') unavailable.add(step.model);
        if (k === 'slow') slowUntil.set(step.model, Date.now() + SLOW_PAUSE);
        if (attempt === 0 && (k === 'busy' || /valid JSON|empty answer/.test(err.message))) {
          await sleep(1500);
          continue;
        }
        errors.push(shortReason(step.provider, step.model, err));
        break;
      }
    }
  }
  const error = new Error(`Every model for the ${role} agent failed: ${errors.join('; ')}`);
  error.rateLimited = errors.length > 0 && errors.every((e) => e.includes('limit'));
  throw error;
}

export function aiReady() {
  return Boolean(testModel || gemini || groq || config.ai.provider === 'ollama');
}
