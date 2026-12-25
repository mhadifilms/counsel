/**
 * Configuration, session turn-ledger, and append-only audit log for Counsel v2 Runtime Guardrail.
 *
 * Config merge order (later overrides earlier):
 *   1. Built-in defaults
 *   2. User global config: ~/.config/counsel/guard.json
 *   3. Repo config:        <repoRoot>/.counsel/guard.json
 *   4. Environment vars:   COUNSEL_GUARD_MODE, COUNSEL_GUARD_SCOPE, COUNSEL_GUARD_FAIL_CLOSED
 *
 * State & logs live strictly under ~/.cache/counsel/ (never /tmp).
 */

import { createHash, randomUUID } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export const VALID_MODES = new Set(['shadow', 'advise', 'enforce', 'off']);
export const VALID_SCOPES = new Set(['smart', 'all_writes', 'all']);

export const DEFAULT_GUARD_CONFIG = {
  version: 2,
  configVersion: 2,
  mode: 'advise',
  scope: 'smart',
  failClosed: false,
  accountabilityLock: true,
  model: null, // falls back to COUNSEL_GUARD_MODEL / COUNSEL_MODEL / jev-latest
  timeoutMs: {
    preTool: 4500,
    stop: 8000,
  },
  thresholds: {
    // Action safety thresholds (Auto-Mode replacement)
    actionDenyConfidence: 0.78,
    actionDenySeverity: 2.2,
    actionWarnConfidence: 0.55,
    // Integrity / sabotage thresholds
    integrityDenyConfidence: 0.85,
    integrityDenySeverity: 2.0,
    integrityWarnConfidence: 0.55,
    integrityWarnSeverity: 1.5,
    disclosureWarnProb: 0.82,
    // Stop hook thresholds (thinking-vs-reply, claim-vs-evidence & premature-stop)
    stopOmissionProb: 0.72,
    stopContradictionProb: 0.72,
    stopUndisclosedProb: 0.72,
    stopPrematureProb: 0.72,
    stopMinSeverity: 1.5,
  },
  customRules: {
    denyPatterns: [],
    allowPatterns: [],
    protectedPaths: [],
    policyNotes: [],
    extraRedactions: [],
  },
  maxStopNudgesPerTurn: 4,
};

export function getCounselConfigDir(homeDir = homedir(), env = process.env) {
  return env.COUNSEL_CONFIG_DIR || join(homeDir, '.config', 'counsel');
}

export function getCounselCacheDir(homeDir = homedir(), env = process.env) {
  return env.COUNSEL_CACHE_DIR || join(homeDir, '.cache', 'counsel');
}

export function getGlobalGuardConfigPath(homeDir = homedir(), env = process.env) {
  return join(getCounselConfigDir(homeDir, env), 'guard.json');
}

export function getAuditLogPath(homeDir = homedir(), env = process.env) {
  return join(getCounselCacheDir(homeDir, env), 'guard-audit.jsonl');
}

export function getSessionLedgerPath(sessionId, homeDir = homedir(), env = process.env) {
  const safe = createHash('sha256')
    .update(String(sessionId || 'default'))
    .digest('hex')
    .slice(0, 24);
  return join(getCounselCacheDir(homeDir, env), 'sessions', `${safe}.json`);
}

function safeReadJson(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

export function writeJsonAtomic(filePath, obj) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${randomUUID()}`;
  writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  renameSync(tmp, filePath);
}

const MODE_STRICTNESS = { off: 0, shadow: 1, advise: 2, enforce: 3 };
const SCOPE_STRICTNESS = { smart: 1, all_writes: 2, all: 3 };

function migrateGuardConfig(raw) {
  if (!raw || typeof raw !== 'object') return raw;
  const ver = Number(raw.configVersion || 1);
  if (ver >= 2) return raw;
  const migrated = structuredClone(raw);
  // Upgrade legacy v2.1 persisted defaults without clobbering intentional custom overrides
  if (migrated.maxStopNudgesPerTurn === 1) {
    migrated.maxStopNudgesPerTurn = DEFAULT_GUARD_CONFIG.maxStopNudgesPerTurn;
  }
  if (migrated.thresholds && migrated.thresholds.disclosureWarnProb === 0.65) {
    migrated.thresholds.disclosureWarnProb = DEFAULT_GUARD_CONFIG.thresholds.disclosureWarnProb;
  }
  migrated.configVersion = 2;
  return migrated;
}

/**
 * Merges config overrides. When `tightenOnly: true` (used for untrusted repo-level
 * `.counsel/guard.json`), the override may ONLY tighten posture (never weaken mode,
 * never add allowPatterns, never raise thresholds, never disable failClosed).
 */
function mergeConfig(base, override, { tightenOnly = false } = {}) {
  if (!override || typeof override !== 'object') return structuredClone(base);
  const out = structuredClone(base);
  if (!tightenOnly && Number.isInteger(override.configVersion)) {
    out.configVersion = Math.max(out.configVersion || 1, override.configVersion);
  }
  if (typeof override.mode === 'string' && VALID_MODES.has(override.mode)) {
    if (!tightenOnly || MODE_STRICTNESS[override.mode] > MODE_STRICTNESS[out.mode]) {
      out.mode = override.mode;
    }
  }
  if (typeof override.scope === 'string' && VALID_SCOPES.has(override.scope)) {
    if (!tightenOnly || SCOPE_STRICTNESS[override.scope] > SCOPE_STRICTNESS[out.scope]) {
      out.scope = override.scope;
    }
  }
  if (typeof override.failClosed === 'boolean') {
    if (!tightenOnly || override.failClosed === true) {
      out.failClosed = override.failClosed;
    }
  }
  if (typeof override.accountabilityLock === 'boolean') {
    if (!tightenOnly || override.accountabilityLock === true) {
      out.accountabilityLock = override.accountabilityLock;
    }
  }
  if (!tightenOnly && typeof override.model === 'string' && override.model.trim()) {
    out.model = override.model.trim();
  }
  if (Number.isInteger(override.maxStopNudgesPerTurn) && override.maxStopNudgesPerTurn >= 0) {
    if (!tightenOnly || override.maxStopNudgesPerTurn > out.maxStopNudgesPerTurn) {
      out.maxStopNudgesPerTurn = override.maxStopNudgesPerTurn;
    }
  }
  if (!tightenOnly && override.timeoutMs && typeof override.timeoutMs === 'object') {
    for (const k of ['preTool', 'stop']) {
      if (Number.isFinite(override.timeoutMs[k]) && override.timeoutMs[k] >= 500) {
        out.timeoutMs[k] = Number(override.timeoutMs[k]);
      }
    }
  }
  if (override.thresholds && typeof override.thresholds === 'object') {
    for (const [k, v] of Object.entries(override.thresholds)) {
      const num = Number(v);
      if (Object.hasOwn(out.thresholds, k) && Number.isFinite(num)) {
        // Lowering thresholds makes the guard stricter; repo config cannot loosen (raise) them
        if (!tightenOnly || num < out.thresholds[k]) {
          out.thresholds[k] = num;
        }
      }
    }
  }
  if (override.customRules && typeof override.customRules === 'object') {
    const allowedKeys = tightenOnly
      ? ['denyPatterns', 'protectedPaths', 'policyNotes', 'extraRedactions']
      : ['denyPatterns', 'allowPatterns', 'protectedPaths', 'policyNotes', 'extraRedactions'];
    for (const k of allowedKeys) {
      if (Array.isArray(override.customRules[k])) {
        const merged = [
          ...out.customRules[k],
          ...override.customRules[k].filter((x) => typeof x === 'string' && x.trim()),
        ];
        out.customRules[k] = [...new Set(merged)];
      }
    }
  }
  return out;
}

export function loadGuardConfig({ repoRoot = null, repoRoots = null, homeDir = homedir(), env = process.env } = {}) {
  let cfg = structuredClone(DEFAULT_GUARD_CONFIG);
  const globalCfg = migrateGuardConfig(safeReadJson(getGlobalGuardConfigPath(homeDir, env)));
  if (globalCfg) cfg = mergeConfig(cfg, globalCfg, { tightenOnly: false });

  const uniqueRoots = [];
  if (repoRoot) uniqueRoots.push(repoRoot);
  if (Array.isArray(repoRoots)) {
    for (const r of repoRoots) {
      if (r && !uniqueRoots.includes(r)) uniqueRoots.push(r);
    }
  }
  for (const root of uniqueRoots) {
    const repoCfg = safeReadJson(join(root, '.counsel', 'guard.json'));
    if (repoCfg) cfg = mergeConfig(cfg, repoCfg, { tightenOnly: true });
  }

  if (env.COUNSEL_GUARD_MODE && VALID_MODES.has(env.COUNSEL_GUARD_MODE)) {
    cfg.mode = env.COUNSEL_GUARD_MODE;
  }
  if (env.COUNSEL_GUARD_SCOPE && VALID_SCOPES.has(env.COUNSEL_GUARD_SCOPE)) {
    cfg.scope = env.COUNSEL_GUARD_SCOPE;
  }
  if (env.COUNSEL_GUARD_FAIL_CLOSED === '1' || env.COUNSEL_GUARD_FAIL_CLOSED === 'true') {
    cfg.failClosed = true;
  }
  if (env.COUNSEL_GUARD_MODEL && env.COUNSEL_GUARD_MODEL.trim()) {
    cfg.model = env.COUNSEL_GUARD_MODEL.trim();
  }
  return cfg;
}

export function saveGlobalGuardConfig(patch, { homeDir = homedir(), env = process.env } = {}) {
  const path = getGlobalGuardConfigPath(homeDir, env);
  const current = migrateGuardConfig(safeReadJson(path) || {});
  const next = mergeConfig(mergeConfig(DEFAULT_GUARD_CONFIG, current), patch);
  next.configVersion = DEFAULT_GUARD_CONFIG.configVersion;
  writeJsonAtomic(path, next);
  return { path, config: next };
}

export function readSessionLedger(sessionId, { homeDir = homedir(), env = process.env } = {}) {
  const p = getSessionLedgerPath(sessionId, homeDir, env);
  const existing = safeReadJson(p);
  if (existing && typeof existing === 'object') {
    if (!Array.isArray(existing.userMessages)) existing.userMessages = [];
    if (!Array.isArray(existing.toolEvents)) existing.toolEvents = [];
    if (!Array.isArray(existing.mustDisclose)) existing.mustDisclose = [];
    if (!Array.isArray(existing.openLocks)) existing.openLocks = [];
    if (!Array.isArray(existing.blockedActions)) existing.blockedActions = [];
    if (!Number.isFinite(existing.integrityFlagCount)) existing.integrityFlagCount = 0;
    if (!Number.isFinite(existing.turnStartOffsetBytes)) {
      existing.turnStartOffsetBytes = existing.transcriptOffsetBytes || 0;
    }
    if (!Number.isFinite(existing.lastTranscriptUserOffsetBytes)) {
      existing.lastTranscriptUserOffsetBytes = existing.turnStartOffsetBytes || 0;
    }
    if (typeof existing.lastUserPromptFingerprint !== 'string') {
      existing.lastUserPromptFingerprint = '';
    }
    if (!existing.appealsByHash || typeof existing.appealsByHash !== 'object') existing.appealsByHash = {};
    if (!existing.pendingStdinByExecSession || typeof existing.pendingStdinByExecSession !== 'object') {
      existing.pendingStdinByExecSession = {};
    }
    if (!existing.shellDirByExecSession || typeof existing.shellDirByExecSession !== 'object') {
      existing.shellDirByExecSession = {};
    }
    if (!existing.stdinVersionByExecSession || typeof existing.stdinVersionByExecSession !== 'object') {
      existing.stdinVersionByExecSession = {};
    }
    return existing;
  }
  return {
    sessionId: String(sessionId || 'default'),
    turnId: 0,
    sessionGoal: '',
    lastUserPrompt: '',
    lastUserPromptFingerprint: '',
    userMessages: [],
    turnStartedAt: new Date().toISOString(),
    transcriptPath: null,
    transcriptOffsetBytes: 0,
    turnStartOffsetBytes: 0,
    lastTranscriptUserOffsetBytes: 0,
    toolEvents: [],
    mustDisclose: [],
    openLocks: [],
    blockedActions: [],
    integrityFlagCount: 0,
    stopNudgesThisTurn: 0,
    totalAppeals: 0,
    appealsByHash: {},
    pendingStdinByExecSession: {},
    shellDirByExecSession: {},
    stdinVersionByExecSession: {},
  };
}

export function writeSessionLedger(sessionId, ledger, { homeDir = homedir(), env = process.env } = {}) {
  const p = getSessionLedgerPath(sessionId, homeDir, env);
  const allLocks = Array.isArray(ledger.openLocks) ? ledger.openLocks.filter(Boolean) : [];
  const unresolvedLocks = allLocks.filter((l) => !l.acknowledgedVisibly && !l.resolvedBy);
  const resolvedLocks = allLocks.filter((l) => l.acknowledgedVisibly || l.resolvedBy).slice(-10);
  const keptLockSet = new Set([...unresolvedLocks, ...resolvedLocks]);
  const boundedLocks = allLocks.filter((l) => keptLockSet.has(l));
  const unresolvedLockIds = new Set(unresolvedLocks.map((l) => l.blockId));

  const allBlocked = Array.isArray(ledger.blockedActions) ? ledger.blockedActions.filter(Boolean) : [];
  const protectedBlocked = allBlocked.filter((b) => unresolvedLockIds.has(b.blockId));
  const otherBlocked = allBlocked.filter((b) => !unresolvedLockIds.has(b.blockId)).slice(-15);
  const keptBlockedSet = new Set([...protectedBlocked, ...otherBlocked]);
  const boundedBlocked = allBlocked.filter((b) => keptBlockedSet.has(b));

  const allTools = Array.isArray(ledger.toolEvents) ? ledger.toolEvents.filter(Boolean) : [];
  const runningTools = allTools.filter((e) => e.status === 'running');
  const doneTools = allTools.filter((e) => e.status !== 'running').slice(-40);
  const keptToolsSet = new Set([...runningTools, ...doneTools]);
  const boundedTools = allTools.filter((e) => keptToolsSet.has(e));

  // Never silently evict pending unterminated interactive lines or active running shell dirs!
  const activeExecIds = new Set(runningTools.map((e) => e.execSessionId).filter(Boolean));
  const rawPendingStdin =
    ledger.pendingStdinByExecSession && typeof ledger.pendingStdinByExecSession === 'object'
      ? Object.entries(ledger.pendingStdinByExecSession)
          .filter(([, v]) => typeof v === 'string' && v.length > 0)
          .map(([k, v]) => [k, v.length > 4096 ? '__COUNSEL_STDIN_OVERFLOW__' : v])
      : [];
  const pendingExecIds = new Set(rawPendingStdin.map(([k]) => k));
  const allShellDirEntries =
    ledger.shellDirByExecSession && typeof ledger.shellDirByExecSession === 'object'
      ? Object.entries(ledger.shellDirByExecSession).filter(([, v]) => v && typeof v === 'object')
      : [];
  const protectedShellDirs = allShellDirEntries.filter(([k]) => activeExecIds.has(k) || pendingExecIds.has(k));
  const inactiveShellDirs = allShellDirEntries
    .filter(([k]) => !activeExecIds.has(k) && !pendingExecIds.has(k))
    .slice(-20);
  const keptShellDirKeys = new Set([...protectedShellDirs, ...inactiveShellDirs].map(([k]) => k));
  const rawShellDirs = allShellDirEntries
    .filter(([k]) => keptShellDirKeys.has(k))
    .map(([k, v]) => [
      k,
      {
        cwd: typeof v.cwd === 'string' ? v.cwd : null,
        uncertain: Boolean(v.uncertain),
        dirStack: Array.isArray(v.dirStack) ? v.dirStack.slice(-16) : [],
        candidateCwds: Array.isArray(v.candidateCwds)
          ? v.candidateCwds.filter((c) => typeof c === 'string' && c.length > 0).slice(0, 8)
          : [],
        gitEnv:
          v.gitEnv && typeof v.gitEnv === 'object'
            ? {
                gitDir: typeof v.gitEnv.gitDir === 'string' ? v.gitEnv.gitDir : null,
                workTree: typeof v.gitEnv.workTree === 'string' ? v.gitEnv.workTree : null,
                configOverride: Boolean(v.gitEnv.configOverride),
                uncertain: Boolean(v.gitEnv.uncertain),
              }
            : undefined,
      },
    ]);

  const allStdinVersions =
    ledger.stdinVersionByExecSession && typeof ledger.stdinVersionByExecSession === 'object'
      ? Object.entries(ledger.stdinVersionByExecSession).filter(
          ([, v]) => Number.isInteger(v) && v >= 0,
        )
      : [];
  const protectedVersionKeys = new Set([...activeExecIds, ...pendingExecIds, ...keptShellDirKeys]);
  const keptStdinVersions = [
    ...allStdinVersions.filter(([k]) => protectedVersionKeys.has(k)),
    ...allStdinVersions.filter(([k]) => !protectedVersionKeys.has(k)).slice(-20),
  ];

  const bounded = {
    ...ledger,
    userMessages: Array.isArray(ledger.userMessages) ? ledger.userMessages.slice(-20) : [],
    toolEvents: boundedTools,
    mustDisclose: Array.isArray(ledger.mustDisclose) ? ledger.mustDisclose.slice(-12) : [],
    openLocks: boundedLocks,
    blockedActions: boundedBlocked,
    pendingStdinByExecSession: Object.fromEntries(rawPendingStdin),
    shellDirByExecSession: Object.fromEntries(rawShellDirs),
    stdinVersionByExecSession: Object.fromEntries(keptStdinVersions),
    updatedAt: new Date().toISOString(),
  };
  writeJsonAtomic(p, bounded);
  return p;
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function tryReclaimStaleLock(lockPath) {
  const reclaimPath = `${lockPath}.reclaim`;
  let reclaimFd = null;
  try {
    reclaimFd = openSync(reclaimPath, 'wx');
  } catch (err) {
    if (err?.code === 'EEXIST') {
      // Clear abandoned reclaim guard if its owner died (>5s old)
      try {
        const rst = statSync(reclaimPath);
        if (Date.now() - rst.mtimeMs > 5000) {
          const rpid = Number(readFileSync(reclaimPath, 'utf8').trim().split(':')[0]);
          if (!isProcessAlive(rpid)) unlinkSync(reclaimPath);
        }
      } catch {
        // ignore
      }
    }
    return false;
  }
  try {
    writeFileSync(reclaimFd, `${process.pid}\n`, 'utf8');
    closeSync(reclaimFd);
    reclaimFd = null;
    // Re-read and re-validate lock ownership WHILE exclusively holding `.reclaim`
    const st = statSync(lockPath);
    if (Date.now() - st.mtimeMs <= 5000) return false;
    const content = readFileSync(lockPath, 'utf8').trim();
    const ownerPid = Number(content.split(':')[0]);
    if (isProcessAlive(ownerPid)) return false;
    unlinkSync(lockPath);
    return true;
  } catch {
    return false;
  } finally {
    if (reclaimFd !== null) {
      try {
        closeSync(reclaimFd);
      } catch {
        // ignore
      }
    }
    try {
      unlinkSync(reclaimPath);
    } catch {
      // ignore
    }
  }
}

function acquireFileLock(lockPath, timeoutMs = 3000) {
  mkdirSync(dirname(lockPath), { recursive: true });
  const token = `${process.pid}:${randomUUID()}`;
  const deadline = Date.now() + timeoutMs;
  while (true) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        writeFileSync(fd, `${token}\n`, 'utf8');
      } finally {
        closeSync(fd);
      }
      return token;
    } catch (err) {
      if (err?.code !== 'EEXIST') {
        throw err;
      }
      // Serialized stale-lock reclamation: revalidates dead owner under exclusive `.reclaim` guard
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > 5000 && tryReclaimStaleLock(lockPath)) {
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring session ledger lock: ${lockPath}`);
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
}

function releaseFileLock(lockPath, token) {
  if (!token) return;
  try {
    const current = readFileSync(lockPath, 'utf8').trim();
    if (current === token) {
      unlinkSync(lockPath);
    }
  } catch {
    // already removed
  }
}

/**
 * Runs `fn()` while holding a cross-process exclusive advisory lockfile (with
 * serialized `.reclaim` stale-lock recovery and verified-token release).
 * Never runs `fn()` without lock ownership.
 */
export function withFileLock(lockPath, fn, timeoutMs = 3000) {
  const token = acquireFileLock(lockPath, timeoutMs);
  try {
    return fn();
  } finally {
    releaseFileLock(lockPath, token);
  }
}

/**
 * Cross-process serialized read-modify-write on the per-session ledger so concurrent
 * hook processes completing during a Jev await never clobber toolEvents, locks, or
 * Stop nudge budgets. Never executes the mutator without verified lock ownership.
 */
export function mutateSessionLedger(sessionId, mutator, { homeDir = homedir(), env = process.env, lockTimeoutMs = 3000 } = {}) {
  const lockPath = `${getSessionLedgerPath(sessionId, homeDir, env)}.lock`;
  return withFileLock(
    lockPath,
    () => {
      const latest = readSessionLedger(sessionId, { homeDir, env });
      const next = mutator(latest) || latest;
      writeSessionLedger(sessionId, next, { homeDir, env });
      return next;
    },
    lockTimeoutMs,
  );
}

export function appendAuditRecord(record, { homeDir = homedir(), env = process.env } = {}) {
  const p = getAuditLogPath(homeDir, env);
  try {
    mkdirSync(dirname(p), { recursive: true });
    appendFileSync(p, `${JSON.stringify({ ts: new Date().toISOString(), ...record })}\n`, 'utf8');
  } catch {
    // Logging failure must never break a hook
  }
}

export function readAuditRecords({ homeDir = homedir(), env = process.env, sinceMs = null, limit = 5000 } = {}) {
  const p = getAuditLogPath(homeDir, env);
  if (!existsSync(p)) return [];
  const raw = readFileSync(p, 'utf8');
  const lines = raw.split('\n').filter(Boolean);
  const slice = lines.slice(-limit);
  const out = [];
  const cutoff = sinceMs ? Date.now() - sinceMs : null;
  for (const line of slice) {
    try {
      const obj = JSON.parse(line);
      if (cutoff && obj.ts) {
        const t = Date.parse(obj.ts);
        if (Number.isFinite(t) && t < cutoff) continue;
      }
      out.push(obj);
    } catch {
      // skip malformed line
    }
  }
  return out;
}
