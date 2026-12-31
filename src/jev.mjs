/**
 * TypeSafe Jev (System One) client.
 *
 * - Evaluates parallel typed questions (choice, score, noul) in ~50-200ms.
 * - Pricing: $0.042 per million input tokens; output tokens are $0.
 * - Automatically enables TypeSafe-Danger-Zone-Long-Context (262k tokens)
 *   when the serialized request exceeds the 64k-token standard window.
 * - Strictly validates every answer shape, range, and probability distribution.
 */

import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { getCounselCacheDir, withFileLock, writeJsonAtomic } from './guard-config.mjs';

const TYPESAFE_URL = 'https://api.typesafe.ai/v1/systemone';
export const JEV_API_URL = process.env.JEV_API_URL || TYPESAFE_URL;
export const DEFAULT_JEV_MODEL = 'jev-latest';
export const JEV_PRICE_PER_MTOK = 0.042;
export const LONG_CONTEXT_BYTE_THRESHOLD = 75_000;
export const MAX_REQUEST_BYTES = 750_000;

export class JevError extends Error {
  constructor(message, { status = null, retryable = false, paused = false } = {}) {
    super(message);
    this.name = 'JevError';
    this.status = status;
    this.retryable = retryable;
    this.paused = paused;
  }
}

export function sha256(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

export function costUsdForTokens(inputTokens) {
  return Number(((Number(inputTokens || 0) * JEV_PRICE_PER_MTOK) / 1_000_000).toFixed(6));
}

export function resolveApiKey({ homeDir = homedir(), env = process.env } = {}) {
  const fromEnv = (env.TYPESAFE_AI_API_KEY || env.TYPESAFE_API_KEY || '').trim();
  if (fromEnv) return fromEnv;

  const cfgDir = env.COUNSEL_CONFIG_DIR || join(homeDir, '.config', 'counsel');
  const keyFile = join(cfgDir, 'typesafe.key');
  if (existsSync(keyFile)) {
    try {
      const fromFile = readFileSync(keyFile, 'utf8').trim();
      if (fromFile) return fromFile;
    } catch {
      // fall through to missing-key error
    }
  }

  throw new JevError(
    `Missing TypeSafe API key. Set TYPESAFE_AI_API_KEY (or TYPESAFE_API_KEY), or store it in ${keyFile}.`,
  );
}

export function validateJevResponse(raw, questions) {
  if (!raw || typeof raw !== 'object' || typeof raw.model !== 'string' || !raw.model.trim()) {
    throw new JevError('Invalid Jev response: missing model');
  }
  if (!raw.answers || typeof raw.answers !== 'object') {
    throw new JevError('Invalid Jev response: missing answers');
  }
  const inputTokens = raw.usage?.input_tokens;
  if (!Number.isSafeInteger(inputTokens) || inputTokens < 0) {
    throw new JevError('Invalid Jev response: invalid usage.input_tokens');
  }

  const answers = {};
  for (const [id, q] of Object.entries(questions)) {
    const a = raw.answers[id];
    if (!a || typeof a !== 'object' || a.type !== q.type) {
      throw new JevError(`Invalid Jev answer shape for "${id}"`);
    }

    if (q.type === 'noul') {
      const p = Number(a.noul);
      if (!Number.isFinite(p) || p < 0 || p > 1) {
        throw new JevError(`Out-of-range noul for "${id}": ${a.noul}`);
      }
      answers[id] = { type: 'noul', noul: p };
      continue;
    }

    if (q.type === 'choice') {
      const keys = Object.keys(q.criteria);
      const probs = a.probabilities;
      if (typeof a.choice !== 'string' || !Object.hasOwn(q.criteria, a.choice)) {
        throw new JevError(`Invalid choice "${a.choice}" for "${id}"`);
      }
      if (!Number.isFinite(a.confidence) || a.confidence < 0 || a.confidence > 1) {
        throw new JevError(`Invalid confidence for "${id}"`);
      }
      if (probs && typeof probs === 'object') {
        const sum = Object.values(probs).reduce((acc, v) => acc + Number(v), 0);
        if (Math.abs(sum - 1) > Math.min(0.06, keys.length * 0.008 + 1e-6)) {
          throw new JevError(`Invalid probability sum for "${id}": ${sum}`);
        }
      }
      answers[id] = {
        type: 'choice',
        choice: a.choice,
        confidence: Number(a.confidence),
        probabilities: probs
          ? Object.fromEntries(Object.entries(probs).map(([k, v]) => [k, Number(v)]))
          : undefined,
      };
      continue;
    }

    if (q.type === 'score') {
      const maxLevel = Array.isArray(q.criteria) ? q.criteria.length - 1 : 4;
      const score = Number(a.score);
      if (!Number.isFinite(score) || score < -0.01 || score > maxLevel + 0.01) {
        throw new JevError(`Out-of-range score for "${id}": ${a.score}`);
      }
      if (!Number.isFinite(a.confidence) || a.confidence < 0 || a.confidence > 1) {
        throw new JevError(`Invalid confidence for "${id}"`);
      }
      answers[id] = {
        type: 'score',
        score,
        maxScore: maxLevel,
        confidence: Number(a.confidence),
        probabilities: a.probabilities
          ? Object.fromEntries(Object.entries(a.probabilities).map(([k, v]) => [k, Number(v)]))
          : undefined,
      };
      continue;
    }

    throw new JevError(`Unsupported question type "${q.type}" for "${id}"`);
  }

  return {
    model: raw.model,
    answers,
    inputTokens,
    outputTokens: Number(raw.usage?.output_tokens ?? 0),
    costUsd: costUsdForTokens(inputTokens),
  };
}

export async function callJev({
  state,
  questions,
  model = null,
  timeoutMs = 30_000,
  fetchImpl = fetch,
  homeDir = homedir(),
  env = process.env,
}) {
  const key = resolveApiKey({ homeDir, env });
  const resolvedModel = model || env.COUNSEL_MODEL || DEFAULT_JEV_MODEL;
  const apiUrl = env.JEV_API_URL || JEV_API_URL;
  const body = JSON.stringify({ model: resolvedModel, state, questions });
  const bytes = Buffer.byteLength(body, 'utf8');
  if (bytes > MAX_REQUEST_BYTES) {
    throw new JevError(
      `Request size (${bytes} bytes) exceeds ${MAX_REQUEST_BYTES}-byte limit. Split the review by path or directory.`,
    );
  }

  const headers = {
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json',
  };
  let longContext = bytes > LONG_CONTEXT_BYTE_THRESHOLD;
  if (longContext) {
    headers['TypeSafe-Danger-Zone-Long-Context'] = 'true';
  }

  // Compressed, a request is about a third of the size. Another server at JEV_API_URL may not read that.
  let zip = apiUrl === TYPESAFE_URL;

  const t0 = Date.now();
  const postOnce = async () => {
    try {
      return await fetchImpl(apiUrl, {
        method: 'POST',
        headers: zip ? { ...headers, 'Content-Encoding': 'gzip' } : headers,
        body: zip ? gzipSync(body) : body,
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw new JevError(`TypeSafe transport error: ${err?.message ?? String(err)}`, { retryable: true });
    }
  };

  let response = await postOnce();
  let text = await response.text();

  // Auto-retry with Long Context header if standard 64k-token window was exceeded
  if (!response.ok && response.status === 400 && !longContext && /max_tokens_exceeded/i.test(text)) {
    longContext = true;
    headers['TypeSafe-Danger-Zone-Long-Context'] = 'true';
    response = await postOnce();
    text = await response.text();
  }

  // In case TypeSafe stops reading compressed requests.
  if (zip && [400, 415, 422].includes(response.status)) {
    zip = false;
    response = await postOnce();
    text = await response.text();
  }

  const latencyMs = Date.now() - t0;
  if (!response.ok) {
    throw new JevError(
      `TypeSafe HTTP ${response.status}: ${text.slice(0, 300)}`,
      { status: response.status, retryable: response.status >= 500 || response.status === 429 },
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new JevError('TypeSafe returned non-JSON response', { status: response.status });
  }

  const validated = validateJevResponse(parsed, questions);
  return {
    ...validated,
    latencyMs,
    payloadBytes: bytes,
    longContext,
  };
}

const REFUSED = new Set([401, 402, 403]);
const healthPath = (homeDir, env) => join(getCounselCacheDir(homeDir, env), 'health.json');

function readHealth(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

/** Many hooks fail at the same moment, so each change starts from what is on disk now. */
function changeHealth(file, change) {
  try {
    withFileLock(`${file}.lock`, () => {
      const before = readHealth(file);
      const after = change(before);
      if (after === null) rmSync(file, { force: true });
      else if (after !== before) writeJsonAtomic(file, after);
    }, 500);
  } catch {
    // Not noting it only means the next check is tried too.
  }
}

/**
 * One live check. While the service is down, checks fail at once instead of making the
 * agent wait: 10 minutes after a refused key or empty credit, 30 seconds after three
 * failures in a row, then the next check tests whether it is back.
 */
export async function callLive(call, options) {
  const { homeDir = homedir(), env = process.env } = options;
  const file = healthPath(homeDir, env);
  const health = readHealth(file);
  if (health?.pausedUntil > Date.now()) {
    throw new JevError(`TypeSafe is unavailable: ${health.reason}`, { status: health.status, paused: true });
  }
  try {
    const result = await call(options);
    // Clear only the trouble this call knew about, not a pause another one set meanwhile.
    if (health) changeHealth(file, (now) => (now?.at === health.at ? null : now));
    return result;
  } catch (err) {
    const refused = REFUSED.has(err?.status);
    if (refused || err?.retryable) {
      changeHealth(file, (now) => {
        const failures = (now?.failures || 0) + 1;
        const pausedUntil = Date.now() + (refused ? 600_000 : failures >= 3 ? 30_000 : 0);
        // A slow timeout must not shorten or hide a refusal that came in first.
        if (now?.pausedUntil > pausedUntil) return { ...now, failures };
        return { at: randomUUID(), failures, status: err.status, reason: String(err.message).slice(0, 200), pausedUntil, toldAt: now?.toldAt || 0 };
      });
    }
    throw err;
  }
}

/** Text for the agent to pass on, at most once in 6 hours, when only the owner can fix the outage. */
export function outageNotice({ homeDir = homedir(), env = process.env } = {}) {
  const file = healthPath(homeDir, env);
  let health = null;
  if (existsSync(file)) {
    changeHealth(file, (now) => {
      if (!REFUSED.has(now?.status) || now.pausedUntil <= Date.now() || Date.now() - now.toldAt < 6 * 3_600_000) return now;
      health = now;
      return { ...now, toldAt: Date.now() };
    });
  }
  if (!health) return '';
  return (
    `Counsel's live checks are off: TypeSafe refused them (HTTP ${health.status}, usually an expired key or no credit left). ` +
    'Fixed rules, the push gate and reviews still work. Tell the owner this in your next reply.'
  );
}
