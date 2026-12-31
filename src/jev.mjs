/**
 * The fast model behind the live checks (TypeSafe Jev). It answers a few typed
 * questions in about 100 ms, for about $0.0001.
 */
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { cacheDir, configDir, logCall, readJson, withLock, writeJson } from './store.mjs';

const URL = 'https://api.typesafe.ai/v1/systemone';

export class JevError extends Error {
  constructor(message, { status = null, retryable = false, paused = false } = {}) {
    super(message);
    this.name = 'JevError';
    this.status = status;
    this.retryable = retryable;
    this.paused = paused;
  }
}

function apiKey(homeDir, env) {
  const file = join(configDir(homeDir), 'typesafe.key');
  const key = env.TYPESAFE_AI_API_KEY || env.TYPESAFE_API_KEY || (existsSync(file) ? readFileSync(file, 'utf8') : '');
  if (!key.trim()) throw new JevError(`Missing TypeSafe API key. Set TYPESAFE_AI_API_KEY, or store it in ${file}.`);
  return key.trim();
}

/** Refuses an answer of the wrong shape, so a bad reply can never read as "safe". */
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
  };
}

export async function callJev({ state, questions, timeoutMs, fetchImpl = fetch, homeDir = homedir(), env = process.env }) {
  const headers = { Authorization: `Bearer ${apiKey(homeDir, env)}`, 'Content-Type': 'application/json' };
  const body = JSON.stringify({ model: 'jev-latest', state, questions });
  const started = Date.now();
  const post = async (zip) => {
    try {
      const response = await fetchImpl(URL, {
        method: 'POST',
        headers: zip ? { ...headers, 'Content-Encoding': 'gzip' } : headers,
        body: zip ? gzipSync(body) : body,
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { response, text: await response.text() };
    } catch (err) {
      throw new JevError(`TypeSafe transport error: ${err?.message ?? String(err)}`, { retryable: true });
    }
  };
  // Compressed, a request is about a third of the size. Send it plain in case TypeSafe stops reading that.
  let { response, text } = await post(true);
  if ([400, 415, 422].includes(response.status)) ({ response, text } = await post(false));
  const { status } = response;
  if (!response.ok) throw new JevError(`TypeSafe HTTP ${status}: ${text.slice(0, 300)}`, { status, retryable: status >= 500 || status === 429 });
  let raw;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new JevError('TypeSafe returned non-JSON response', { status });
  }
  return { ...validateJevResponse(raw, questions), latencyMs: Date.now() - started };
}

const REFUSED = new Set([401, 402, 403]);
const healthPath = (homeDir) => join(cacheDir(homeDir), 'health.json');

/** Many hooks fail at the same moment, so each change starts from what is on disk now. */
function changeHealth(file, change) {
  try {
    withLock(file, () => {
      const before = readJson(file);
      const after = change(before);
      if (after === null) rmSync(file, { force: true });
      else if (after !== before) writeJson(file, after);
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
  const file = healthPath(options.homeDir);
  const health = readJson(file);
  if (health?.pausedUntil > Date.now()) {
    throw new JevError(`TypeSafe is unavailable: ${health.reason}`, { status: health.status, paused: true });
  }
  try {
    const result = await call(options);
    logCall({ tool: options.tool, ms: result?.latencyMs, tokens: result?.inputTokens }, options.homeDir);
    // Clear only the trouble this call knew about, not a pause another one set meanwhile.
    if (health) changeHealth(file, (now) => (now?.at === health.at ? null : now));
    return result;
  } catch (err) {
    logCall({ tool: options.tool, error: String(err?.message || err).slice(0, 200) }, options.homeDir);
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
export function outageNotice({ homeDir = homedir() } = {}) {
  const file = healthPath(homeDir);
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
