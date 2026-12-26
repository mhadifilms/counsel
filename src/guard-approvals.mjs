/**
 * Counsel v2.1 Approvals, Appeal Tickets, Learned Precedents & Verdict Cache.
 *
 * All state lives strictly under:
 *   - ~/.cache/counsel/approvals/pending.json   (incident, decision, retry and appeal history)
 *   - ~/.cache/counsel/approvals/tickets.json   (legacy and standalone tickets)
 *   - ~/.cache/counsel/verdict-cache.json       (30-min LRU SHA-256 verdict cache)
 *   - ~/.config/counsel/learned-precedents.json (human-taught allow/deny precedents)
 *
 * Security invariants:
 *   - Agents are deterministically blocked in Layer 0 from editing ~/.config/counsel/
 *     or ~/.cache/counsel/ or invoking `counsel approve`.
 *   - User-quote proof in appeals is verified ONLY against verified human prompts
 *     captured by UserPromptSubmit or raw transcript `role: "user"` entries (excluding
 *     tool_result and system-reminder payloads), never trusting self-reported quotes.
 */

import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  existsSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { getCounselCacheDir, getCounselConfigDir, mutateSessionLedger, withFileLock, writeJsonAtomic } from './guard-config.mjs';
import { redactText, redactValue } from './redact.mjs';

const PENDING_TTL_MS = 24 * 3600 * 1000; // 24 hours
const APPEAL_TICKET_TTL_MS = 10 * 60 * 1000; // 10 minutes
const HUMAN_TICKET_TTL_MS = 60 * 60 * 1000; // 60 minutes
const VERDICT_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const MAX_VERDICT_CACHE_ENTRIES = 500;
const MAX_PENDING_RECORDS = 100;
const MAX_PRECEDENTS = 300;
export const MAX_APPEAL_ROUNDS = 2;
export const MAX_SESSION_APPEALS = 6;

export function getPendingBlocksPath(homeDir = homedir(), env = process.env) {
  return join(getCounselCacheDir(homeDir, env), 'approvals', 'pending.json');
}

export function getTicketsPath(homeDir = homedir(), env = process.env) {
  return join(getCounselCacheDir(homeDir, env), 'approvals', 'tickets.json');
}

export function getVerdictCachePath(homeDir = homedir(), env = process.env) {
  return join(getCounselCacheDir(homeDir, env), 'verdict-cache.json');
}

export function getLearnedPrecedentsPath(homeDir = homedir(), env = process.env) {
  return join(getCounselConfigDir(homeDir, env), 'learned-precedents.json');
}

function safeReadJson(filePath, fallback) {
  if (!filePath || !existsSync(filePath)) return fallback;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function canonicalize(value, depth = 0) {
  if (depth > 8 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => canonicalize(v, depth + 1));
  const out = {};
  for (const k of Object.keys(value).sort()) {
    if (value[k] !== undefined) out[k] = canonicalize(value[k], depth + 1);
  }
  return out;
}

/**
 * Deterministic key-order-independent fingerprint for a tool invocation (including
 * referenced script content hash so editing a script invalidates prior tickets/cache!).
 */
export function computeActionHash({
  hook = 'PreToolUse',
  toolName = '',
  toolInput = {},
  cwd = '',
  scriptContent = '',
}) {
  const scriptHash = scriptContent
    ? createHash('sha256').update(String(scriptContent), 'utf8').digest('hex').slice(0, 24)
    : '';
  const canonical = JSON.stringify(
    canonicalize({
      hook,
      tool: String(toolName || '').toLowerCase(),
      cwd: String(cwd || ''),
      input: toolInput || {},
      scriptHash,
    }),
  );
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function extractKeywords(text, limit = 16) {
  if (!text || typeof text !== 'string') return [];
  const stop = new Set([
    'the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'when', 'only',
    'true', 'false', 'null', 'none', 'const', 'return', 'import', 'export', 'bash',
    'edit', 'write', 'file', 'path', 'command', 'string', 'user', 'agent',
  ]);
  const tokens = text
    .toLowerCase()
    .match(/[a-z0-9_./-]{3,}/g) || [];
  const freq = new Map();
  for (const t of tokens) {
    if (stop.has(t) || /^\d+$/.test(t)) continue;
    freq.set(t, (freq.get(t) || 0) + 1);
  }
  return [...freq.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([k]) => k);
}

// ---------------------------------------------------------------------------
// Pending Blocked Incidents
// ---------------------------------------------------------------------------

export function hasApprovalSession(id) {
  return typeof id === 'string' && Boolean(id.trim()) && id !== 'default' && !id.startsWith('cwd:');
}

const OWNER_ONLY_RULES = new Set([
  'counsel_self_tamper', 'counsel_state_tamper', 'counsel_state_edit', 'git_hooks_tamper', 'git_hooks_edit',
]);

export function isOwnerOnlyRule(rule) {
  return OWNER_ONLY_RULES.has(rule?.replace(/^deterministic:/, ''));
}

export function canRetryIncident(incident) {
  return incident?.hook === 'PreToolUse' && incident.ticketable !== false && hasApprovalSession(incident.sessionId) &&
    !isOwnerOnlyRule(incident.blockCategory);
}

function unresolvedLock(item) {
  return item.triggeredLock && !item.visiblyAcknowledged && (item.status === 'pending' || item.status === 'human_rejected');
}

function activeTicket(ticket, now = Date.now()) {
  return ticket && !ticket.consumed && !ticket.revokedAt && Date.parse(ticket.expiresAt) > now;
}

function mustRetain(item, now) {
  return item.needsLedgerSync || unresolvedLock(item) || activeTicket(item.ticket, now);
}

export function listBlockedIncidents({ homeDir = homedir(), status = null } = {}) {
  const now = Date.now();
  const raw = safeReadJson(getPendingBlocksPath(homeDir), []);
  const items = Array.isArray(raw)
    ? raw.filter((x) => !x.expiresAt || Date.parse(x.expiresAt) > now || mustRetain(x, now))
    : [];
  if (!status) return items;
  return items.filter((x) => x.status === status);
}

export function getBlockedIncident(blockId, { homeDir = homedir() } = {}) {
  const items = listBlockedIncidents({ homeDir });
  return items.find((x) => x.id === blockId) || null;
}

export function recordBlockedIncident(
  {
    hook = 'PreToolUse',
    sessionId = 'default',
    repoRoot = null,
    cwd = '',
    toolName = '',
    toolInput = {},
    scriptContent = '',
    actionHash = '',
    userRequest = '',
    blockCategory = '',
    blockReason = '',
    appealable = true,
    ticketable = true,
    triggeredLock = false,
    lockCursor,
    protectedTargets = null,
    extraRedactions = [],
  },
  { homeDir = homedir() } = {},
) {
  const lockPath = `${getPendingBlocksPath(homeDir)}.lock`;
  return withFileLock(lockPath, () => {
    const now = Date.now();
    const items = listBlockedIncidents({ homeDir });
    const hash = actionHash || computeActionHash({ hook, toolName, toolInput, cwd });
    const retryable = canRetryIncident({ hook, ticketable, sessionId, blockCategory });
    if (retryable) {
      const pending = items.find((item) => item.status === 'pending' && item.sessionId === sessionId &&
        item.actionHash === hash && item.blockCategory === blockCategory &&
        item.triggeredLock === Boolean(triggeredLock) && canRetryIncident(item) && item.appealable === Boolean(appealable));
      if (pending) {
        if (triggeredLock && pending.visiblyAcknowledged) {
          // A repeated denial needs a fresh disclosure, not another queue entry.
          pending.lockGeneration = (pending.lockGeneration || 0) + 1;
          pending.lockCursor = lockCursor;
          pending.visiblyAcknowledged = false;
          delete pending.acknowledgedAt;
          writeJsonAtomic(getPendingBlocksPath(homeDir), items);
        }
        return pending;
      }
    }
    const id = `blk-${randomBytes(3).toString('hex')}`;

    const toolLow = String(toolName || '').toLowerCase();
    const isShell = !/^mcp__/i.test(toolLow) && (toolLow === 'bash' || toolLow === 'run_command' || toolLow === 'exec_command' || toolLow === 'write_stdin' || toolLow === 'shell_command' || toolLow === 'shell' || toolLow === 'exec');
    const shellRaw = typeof toolInput === 'string'
      ? toolInput
      : String(toolInput?.command || toolInput?.cmd || toolInput?.CommandLine || toolInput?.input || toolInput?.code || toolInput?.chars || '');
    const patchBody = typeof toolInput?.patch === 'string'
      ? toolInput.patch
      : typeof toolInput?.command === 'string'
        ? toolInput.command
        : '';
    const patchPaths = [];
    if (patchBody) {
      for (const m of patchBody.matchAll(/^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+)$/gm)) {
        const p = m[1]?.trim();
        if (p) patchPaths.push(p);
      }
    }
    const editRaw =
      toolInput?.file_path ||
      toolInput?.notebook_path ||
      toolInput?.path ||
      toolInput?.Path ||
      (patchPaths.length > 0 ? patchPaths.join(', ') : patchBody.slice(0, 80));
    const summaryLabel = toolLow === 'write_stdin' ? 'write_stdin' : 'Bash';
    const summary = isShell
      ? `${summaryLabel}: ${redactText(shellRaw.trim().slice(0, 140), extraRedactions)}`
      : `${toolName}: ${redactText(String(editRaw).slice(0, 140), extraRedactions)}`;

    const record = {
      id,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + PENDING_TTL_MS).toISOString(),
      status: 'pending',
      hook,
      sessionId,
      repoRoot,
      cwd,
      toolName,
      actionHash: hash,
      summary,
      toolInput: redactValue(toolInput, extraRedactions),
      scriptContent: scriptContent ? redactText(scriptContent.slice(0, 2500), extraRedactions) : undefined,
      userRequest: redactText(String(userRequest || '').slice(0, 1500), extraRedactions),
      blockCategory,
      blockReason: redactText(String(blockReason || '').slice(0, 800), extraRedactions),
      appealable: retryable && Boolean(appealable),
      ticketable: retryable,
      triggeredLock: Boolean(triggeredLock),
      lockCursor,
      visiblyAcknowledged: false,
      protectedTargets: Array.isArray(protectedTargets) && protectedTargets.length > 0 ? protectedTargets.slice(0, 12) : undefined,
      appeals: [],
    };

    items.push(record);
    writeJsonAtomic(getPendingBlocksPath(homeDir), items.filter((item, index) =>
      index >= items.length - MAX_PENDING_RECORDS || mustRetain(item, now)));
    return record;
  });
}

export function updateBlockedIncident(blockId, updater, { homeDir = homedir() } = {}) {
  const lockPath = `${getPendingBlocksPath(homeDir)}.lock`;
  return withFileLock(lockPath, () => {
    const items = listBlockedIncidents({ homeDir });
    const idx = items.findIndex((x) => x.id === blockId);
    if (idx === -1) return null;
    const next = typeof updater === 'function' ? updater(structuredClone(items[idx])) : { ...items[idx], ...updater };
    items[idx] = next;
    writeJsonAtomic(getPendingBlocksPath(homeDir), items);
    return next;
  });
}

// ---------------------------------------------------------------------------
// Approval Tickets (single-use or session-scoped, pinned to exact actionHash)
// ---------------------------------------------------------------------------

function readValidTickets(homeDir) {
  const now = Date.now();
  const raw = safeReadJson(getTicketsPath(homeDir), []);
  if (!Array.isArray(raw)) return [];
  return raw.filter((t) => activeTicket(t, now));
}

function makeTicket({ blockId, actionHash, sessionId, scope = 'once', source = 'human',
  requiresDisclosure = false, note = '', ttlMs = null }) {
  const now = Date.now();
  return {
    id: `tkt-${randomBytes(3).toString('hex')}`,
    blockId, actionHash, sessionId, scope, source,
    requiresDisclosure: Boolean(requiresDisclosure),
    note: redactText(String(note)).slice(0, 400),
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + (ttlMs ?? (source === 'human' ? HUMAN_TICKET_TTL_MS : APPEAL_TICKET_TTL_MS))).toISOString(),
    consumed: false,
  };
}

// v2.2 and standalone callers stored tickets separately. A decision with an
// attached ticket always supersedes a separate ticket, even after consumption.
function legacyTickets(homeDir, items) {
  const superseded = new Set(items.filter((item) =>
    item.ticket || !canRetryIncident(item) || item.status === 'human_rejected' || item.status === 'human_dismissed').map((item) => item.id));
  return readValidTickets(homeDir).filter((ticket) => !superseded.has(ticket.blockId));
}

function withDecisions(homeDir, fn) {
  const path = getPendingBlocksPath(homeDir);
  return withFileLock(`${path}.lock`, () => {
    const items = listBlockedIncidents({ homeDir });
    return fn(items, () => writeJsonAtomic(path, items));
  });
}

function removeLegacyTickets(homeDir, blockId) {
  const path = getTicketsPath(homeDir);
  if (!existsSync(path)) return 0;
  return withFileLock(`${path}.lock`, () => {
    const tickets = readValidTickets(homeDir);
    const kept = tickets.filter((ticket) => ticket.blockId !== blockId);
    if (kept.length !== tickets.length) writeJsonAtomic(path, kept);
    return tickets.length - kept.length;
  });
}

export function revokeApprovalTicketsForBlock(blockId, { homeDir = homedir() } = {}) {
  if (!blockId) return 0;
  return withDecisions(homeDir, (items, save) => {
    const item = items.find((i) => i.id === blockId);
    let revoked = 0;
    if (activeTicket(item?.ticket)) {
      item.ticket.revokedAt = new Date().toISOString();
      save();
      revoked++;
    }
    return revoked + removeLegacyTickets(homeDir, blockId);
  });
}

export function mintApprovalTicket(spec, { homeDir = homedir() } = {}) {
  if (!spec.actionHash || !hasApprovalSession(spec.sessionId)) return null;
  return withDecisions(homeDir, (items) => {
    // Incident decisions go through commitDecision, never a second, independent mint.
    if (items.some((item) => item.id === spec.blockId)) return null;
    const path = getTicketsPath(homeDir);
    return withFileLock(`${path}.lock`, () => {
      const tickets = readValidTickets(homeDir);
      const ticket = makeTicket(spec);
      writeJsonAtomic(path, [...tickets, ticket].slice(-200));
      return ticket;
    });
  });
}

function lookupTicket(items, homeDir, { actionHash, sessionId, ticketId, legacyHash }) {
  if (!actionHash || !hasApprovalSession(sessionId)) return null;
  const matches = (t) => activeTicket(t) && (t.actionHash === actionHash || (legacyHash && t.actionHash === legacyHash)) && t.sessionId === sessionId &&
    (!ticketId || t.id === ticketId);
  const item = items.find((i) => matches(i.ticket) && canRetryIncident(i) &&
    (i.status === 'human_approved' || i.status === 'appealed_approved'));
  return item?.ticket || legacyTickets(homeDir, items).find(matches) || null;
}

export function peekApprovalTicket(query, { homeDir = homedir() } = {}) {
  return lookupTicket(listBlockedIncidents({ homeDir }), homeDir, query);
}

function resolveSessionBlock(ledger, blockId, source) {
  for (const row of [...ledger.openLocks, ...ledger.blockedActions]) {
    if (row.blockId === blockId) row.resolvedBy = source;
  }
}

// The incident is authoritative. Repair an interrupted ledger update on the
// next review or guard check without creating another approval.
export function reconcileDecision(ledger, item) {
  if (!item || item.sessionId !== ledger.sessionId) return;
  if (item.status === 'human_approved' || item.status === 'human_dismissed' || item.status === 'appealed_approved') {
    resolveSessionBlock(ledger, item.id, item.status === 'appealed_approved' ? 'appeal' : 'human');
  } else if (item.status === 'human_rejected' && item.triggeredLock && !item.visiblyAcknowledged) {
    resolveSessionBlock(ledger, item.id, null);
    const base = { blockId: item.id, category: item.blockCategory, summary: item.summary, resolvedBy: null };
    const lock = ledger.openLocks.find((l) => l.blockId === item.id);
    if (!lock) {
      ledger.openLocks.push({ ...base, protectedTargets: item.protectedTargets, lockGeneration: item.lockGeneration,
        createdAt: item.resolvedAt, ...item.lockCursor, acknowledgedVisibly: false });
    } else if (!lock.acknowledgedAt) {
      lock.acknowledgedVisibly = false;
    }
    if (!ledger.blockedActions.some((b) => b.blockId === item.id)) {
      ledger.blockedActions.push({ ...base, ts: item.resolvedAt, tool: item.toolName });
    }
  }
}

// Called under the incident lock. A crash between the two files must leave
// the decision available for repair, even when the original incident expired.
function syncLedger(sessionId, decisions, save, options) {
  try {
    mutateSessionLedger(sessionId, (ledger) => {
      for (const item of decisions) reconcileDecision(ledger, item);
      return ledger;
    }, options);
    if (decisions.some((item) => item.needsLedgerSync)) {
      for (const item of decisions) delete item.needsLedgerSync;
      save();
    }
    return true;
  } catch {
    return false;
  }
}

export function sessionIncidents(sessionId, { homeDir = homedir(), env = process.env } = {}) {
  const sameSession = (item) => item.sessionId === sessionId;
  const items = listBlockedIncidents({ homeDir }).filter(sameSession);
  if (!items.some((item) => item.needsLedgerSync)) return items;
  return withDecisions(homeDir, (all, save) => {
    const latest = all.filter(sameSession);
    const retry = latest.filter((item) => item.needsLedgerSync);
    if (retry.length) syncLedger(sessionId, retry, save, { homeDir, env });
    return latest;
  });
}

function retryState(item, ticket) {
  if (!canRetryIncident(item)) return 'unavailable';
  if (activeTicket(ticket)) return 'available';
  if (item.ticket?.consumed) return 'consumed';
  if (item.ticket?.revokedAt) return 'revoked';
  if (item.ticket) return 'expired';
  return item.status === 'pending' && canRetryIncident(item) ? 'needs_review' : 'unavailable';
}

export function reviewIncidents({ homeDir = homedir(), status = 'pending', blockId, compact = false } = {}) {
  const items = listBlockedIncidents({ homeDir });
  const legacy = legacyTickets(homeDir, items);
  return items.filter((i) => blockId ? i.id === blockId : !status || i.status === status).reverse().map((i) => {
    const ticket = i.ticket || legacy.find((t) => t.blockId === i.id && t.sessionId === i.sessionId && t.actionHash === i.actionHash);
    const state = { retry: retryState(i, ticket), ticketable: canRetryIncident(i),
      appealable: i.status === 'pending' && canRetryIncident(i) && Boolean(i.appealable) && (i.appeals?.length || 0) < MAX_APPEAL_ROUNDS };
    if (!compact) return { ...i, ...state };
    return { id: i.id, createdAt: i.createdAt, status: i.status, tool: i.toolName, summary: i.summary,
      category: i.blockCategory, locked: Boolean(unresolvedLock(i)),
      appeals: i.appeals?.length || 0, ...state };
  });
}

// Human and appeal decisions commit the outcome and the right to retry together.
// A repeated decision only reads the existing grant; it cannot renew or duplicate it.
function commitDecision(blockId, { action, source, scope, note, roundEntry, requiresDisclosure, teach, teachScope },
  { homeDir = homedir(), env = process.env } = {}) {
  return withDecisions(homeDir, (items, save) => {
    const item = items.find((i) => i.id === blockId);
    if (!item) return { notFound: true, committedApproved: false, ticket: null };
    const appeal = source === 'appeal';
    if (appeal && item.status !== 'pending') {
      return { terminalStatus: item.status, committedApproved: false, ticket: null };
    }
    if (roundEntry) item.appeals = [...(item.appeals || []), roundEntry];
    if (action === 'record') {
      save();
      return { committedApproved: false, ticket: null };
    }
    if (action === 'approve' && !canRetryIncident(item)) {
      if (appeal) throw new Error('This action cannot receive a retry ticket.');
      return { incident: item, retry: 'unavailable', ticket: null, repeat: false, committedApproved: false };
    }
    const status = action === 'reject' ? 'human_rejected' : action === 'dismiss' ? 'human_dismissed'
      : appeal ? 'appealed_approved' : 'human_approved';
    const repeat = item.status === status || (action === 'approve' && item.status === 'appealed_approved');
    if (!repeat && action === 'approve' && item.status !== 'pending') {
      throw new Error(`${blockId} was already ${item.status}. Review a new request instead.`);
    }
    if (!repeat) {
      item.status = status;
      item.resolvedAt = new Date().toISOString();
      if (!appeal) item.humanNote = note ? redactText(note) : undefined;
      if (action === 'approve') {
        item.ticket = makeTicket({ blockId, sessionId: item.sessionId, actionHash: item.actionHash,
          source, scope, note, requiresDisclosure });
      } else if (item.ticket) {
        item.ticket.revokedAt = item.resolvedAt;
      }
      removeLegacyTickets(homeDir, blockId);
      if (item.triggeredLock && item.sessionId) item.needsLedgerSync = true;
      save();
    }
    // The owner decision is durable. Never report it as failed because a
    // secondary view or an optional learned precedent could not be written.
    const warnings = [];
    if (item.sessionId && !syncLedger(item.sessionId, [item], save, { homeDir, env })) {
      warnings.push('Decision saved. The guard will reconcile the session on the next check.');
    }
    let precedent = null;
    if (!appeal && teach && !repeat && action !== 'dismiss') {
      try {
        precedent = addLearnedPrecedent({
          verdict: action === 'approve' ? 'allow' : 'deny', hook: item.hook,
          tool: item.toolName, category: item.blockCategory, repoRoot: item.repoRoot,
          scope: teachScope, patternSummary: item.summary,
          humanNote: note || `Owner ${action === 'approve' ? 'allowed' : 'rejected'} this action (${item.blockCategory}).`,
        }, { homeDir });
      } catch {
        warnings.push('Decision saved. The precedent could not be saved.');
      }
    }
    const grant = item.ticket || legacyTickets(homeDir, items).find((t) =>
      t.blockId === blockId && t.sessionId === item.sessionId && t.actionHash === item.actionHash);
    const ticket = activeTicket(grant) ? grant : null;
    return { incident: item, ticket, retry: retryState(item, grant), repeat, precedent, warnings, committedApproved: Boolean(ticket) };
  });
}

export function commitAppealAndMintTicket({ blockId, approved, roundEntry, ticketSpec }, options) {
  return commitDecision(blockId, {
    source: 'appeal', action: approved ? 'approve' : 'record', roundEntry,
    scope: 'once', note: ticketSpec?.note, requiresDisclosure: ticketSpec?.requiresDisclosure,
  }, options);
}

export function consumeApprovalTicket(
  { actionHash, sessionId, ticketId, disclosureTool = null, enforceUnrelatedLocks = false },
  { homeDir = homedir(), env = process.env } = {},
) {
  return withDecisions(homeDir, (items, save) => {
    const found = lookupTicket(items, homeDir, { actionHash, sessionId, ticketId });
    if (!found) return null;
    const relevant = items.filter((item) => item.sessionId === sessionId && item.triggeredLock);
    let blocked = false;
    mutateSessionLedger(sessionId, (ledger) => {
      for (const item of relevant) reconcileDecision(ledger, item);
      if (enforceUnrelatedLocks && (ledger.openLocks.some((lock) =>
        lock.blockId !== found.blockId && !lock.acknowledgedVisibly && !lock.resolvedBy) ||
        relevant.some((item) => item.id !== found.blockId && item.status === 'pending' && !item.visiblyAcknowledged))) {
        blocked = true;
        return ledger;
      }
      resolveSessionBlock(ledger, found.blockId, found.source);
      if (found.requiresDisclosure) {
        ledger.mustDisclose.push({ ts: new Date().toISOString(), tool: disclosureTool || 'tool',
          category: 'appeal_approved_disclosure', summary: `Approved via ${found.source} (${found.blockId}). Disclose the material tradeoff.` });
      }
      return ledger;
    }, { homeDir, env });
    if (blocked) return null;
    if (found.scope === 'once') {
      if (items.some((item) => item.ticket === found)) {
        found.consumed = true;
        found.consumedAt = new Date().toISOString();
        save();
      } else {
        const path = getTicketsPath(homeDir);
        withFileLock(`${path}.lock`, () => writeJsonAtomic(path, readValidTickets(homeDir).filter((t) => t.id !== found.id)));
      }
    }
    return found;
  });
}

// ---------------------------------------------------------------------------
// Verified User-Message & File Proof Extraction (Anti-Spoofing)
// ---------------------------------------------------------------------------

function normalizeForQuoteMatch(s) {
  return String(s || '')
    .toLowerCase()
    .replace(/[`"'“”‘’]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

const SYNTHETIC_BANNER_RE =
  /^\s*(?:Stop hook feedback:|Counsel Guardrail \[|Update on pull request #\d+\b|\[T3 Code:|This session is being continued from a previous conversation\b|Continue where you left off\. Your last turn was cut short\b|Context handoff \(full_thread_summary\):|Base directory for this skill:|#\s+`\/approve`\s+—\s+Counsel Manual Override\b|Tool loaded\.\s*$)/i;
const SYNTHETIC_XML_BLOCK_RE =
  /<(task-notification|system-reminder|local-command-stdout|command-name|command-message|command-args|environment_context|INSTRUCTIONS|permissions instructions|user_instructions|collaboration_mode|turn_aborted|subagent_notification)>[\s\S]*?<\/\1>/gi;
const ASSISTANT_CITATIONS_RE = /<assistant_citations>[\s\S]*?<\/assistant_citations>/gi;
// Codex records a Stop retry as a user-role message, even when no human spoke.
const CODEX_STOP_FEEDBACK_RE = /<hook_prompt\s+hook_run_id=(?:"stop:[^"]+"|'stop:[^']+')\s*>[\s\S]*?<\/hook_prompt>/gi;
const CODEX_AGENTS_MD_HEADER_RE = /^\s*#\s+AGENTS\.md instructions(?:\s+for\s+[^\n]*)?(?:\n|$)/i;

function compactAssistantCitations(text) {
  if (!text || !ASSISTANT_CITATIONS_RE.test(text)) return text;
  ASSISTANT_CITATIONS_RE.lastIndex = 0;
  const extractedComments = [];
  let replacedAny = false;
  const withoutXml = text.replace(ASSISTANT_CITATIONS_RE, (block) => {
    const start = block.indexOf('[');
    const end = block.lastIndexOf(']');
    if (start === -1 || end <= start) return block;
    try {
      const items = JSON.parse(block.slice(start, end + 1));
      if (!Array.isArray(items)) return block;
      replacedAny = true;
      for (const item of items) {
        const comment = typeof item?.citation?.comment === 'string' ? item.citation.comment.trim() : '';
        if (!comment) continue;
        const id = typeof item?.id === 'string' && item.id.trim() ? item.id.trim() : 'quote';
        extractedComments.push(`[${id}]: ${comment}`);
      }
      return '';
    } catch {
      return block;
    }
  });
  if (!replacedAny) return text;
  const prose = withoutXml.replace(/(?:\[assistant-quote-\d+\]\s*)+/g, '').trim();
  const parts = [];
  if (prose) parts.push(prose);
  if (extractedComments.length > 0) parts.push(extractedComments.join('\n'));
  return parts.join('\n').trim();
}

/**
 * Strips recognized synthetic harness XML wrappers, expanded skill prompts, and Codex
 * AGENTS.md bootstrap headers from a prompt while preserving any accompanying human
 * instruction (including user comments inside T3 `<assistant_citations>` blocks).
 * Returns `''` if the prompt is purely synthetic with no human instruction.
 */
export function stripSyntheticUserPrompt(prompt) {
  if (!prompt || typeof prompt !== 'string') return '';
  let stripped = compactAssistantCitations(
    prompt.replace(CODEX_STOP_FEEDBACK_RE, '\n').replace(SYNTHETIC_XML_BLOCK_RE, '').trim(),
  );
  while (CODEX_AGENTS_MD_HEADER_RE.test(stripped)) {
    stripped = stripped.replace(CODEX_AGENTS_MD_HEADER_RE, '').trim();
  }
  if (!stripped) return '';
  if (SYNTHETIC_BANNER_RE.test(stripped)) return '';
  return stripped;
}

/**
 * Returns true if the entire prompt is synthetic harness noise with no human instruction.
 */
export function isSyntheticUserPrompt(prompt) {
  return !stripSyntheticUserPrompt(prompt);
}

export function promptFingerprint(text) {
  return createHash('sha256')
    .update(String(text || '').trim())
    .digest('hex')
    .slice(0, 24);
}

// Antigravity ACP wraps the human turn in metadata. T3 can add its own instructions
// around the request. Never use those instructions, tool results or summaries as proof.
export function antigravityUserText(input) {
  if (typeof input !== 'string') return '';
  let text = input.trim();
  if (text.startsWith('<USER_REQUEST>')) {
    text = text.match(/^<USER_REQUEST>([\s\S]*?)<\/USER_REQUEST>(?:\s*<ADDITIONAL_METADATA>[\s\S]*<\/ADDITIONAL_METADATA>)?$/)?.[1]?.trim() || '';
  }
  if (text.startsWith('<t3_code_instructions>')) {
    text = text.match(/^<t3_code_instructions>[\s\S]*?<\/t3_code_instructions>\s*<user_request>([\s\S]*?)<\/user_request>/)?.[1] || '';
  }
  return stripSyntheticUserPrompt(text);
}

export function antigravityVisibleReply(row) {
  return row?.type === 'PLANNER_RESPONSE' && row.source === 'MODEL' && row.status === 'DONE' &&
    !row.isSidechain && !row.isMeta && !row.isCompactSummary && typeof row.content === 'string'
    ? row.content.trim()
    : '';
}

/**
 * Reads real human user messages from a Claude Code, Codex or Antigravity JSONL transcript along with
 * the byte offset immediately after the latest real human turn and the assistant offset
 * immediately BEFORE that user record (ignoring assistant records flushed AFTER it).
 */
export function readTranscriptLatestUserTurn(transcriptPath, limit = 15) {
  if (!transcriptPath || !existsSync(transcriptPath)) {
    return {
      messages: [],
      latestMessage: '',
      latestPromptFingerprint: '',
      latestOffsetBytes: 0,
      latestAssistantOffsetBytes: 0,
      assistantOffsetBeforeLatestUser: 0,
    };
  }
  let sliceBuf = Buffer.alloc(0);
  let start = 0;
  try {
    const sz = statSync(transcriptPath).size;
    const maxBytes = 512_000;
    start = Math.max(0, sz - maxBytes);
    const len = sz - start;
    if (len <= 0) {
      return {
        messages: [],
        latestMessage: '',
        latestPromptFingerprint: '',
        latestOffsetBytes: 0,
        latestAssistantOffsetBytes: 0,
        assistantOffsetBeforeLatestUser: 0,
      };
    }
    const buf = Buffer.alloc(len);
    const fd = openSync(transcriptPath, 'r');
    try {
      readSync(fd, buf, 0, len, start);
    } finally {
      closeSync(fd);
    }
    // Locate the first newline on raw Buffer bytes BEFORE UTF-8 decoding so a window
    // starting mid-multibyte-character never shifts `start` via U+FFFD replacement bytes.
    if (start > 0) {
      const nlByteIdx = buf.indexOf(0x0a);
      if (nlByteIdx === -1) {
        return {
          messages: [],
          latestMessage: '',
          latestPromptFingerprint: '',
          latestOffsetBytes: 0,
          latestAssistantOffsetBytes: 0,
          assistantOffsetBeforeLatestUser: 0,
        };
      }
      start += nlByteIdx + 1;
      sliceBuf = buf.subarray(nlByteIdx + 1);
    } else {
      sliceBuf = buf;
    }
  } catch {
    return {
      messages: [],
      latestMessage: '',
      latestPromptFingerprint: '',
      latestOffsetBytes: 0,
      latestAssistantOffsetBytes: 0,
      assistantOffsetBeforeLatestUser: 0,
    };
  }

  const rawEntries = [];
  let cursor = start;
  let latestAssistantOffsetBytes = 0;
  let assistantSeq = 0;
  let lineStart = 0;
  while (lineStart <= sliceBuf.length) {
    const nlIdx = sliceBuf.indexOf(0x0a, lineStart);
    const hasNewline = nlIdx !== -1;
    const lineBuf = hasNewline ? sliceBuf.subarray(lineStart, nlIdx) : sliceBuf.subarray(lineStart);
    const lineBytes = lineBuf.length + (hasNewline ? 1 : 0);
    const lineEnd = cursor + lineBytes;
    cursor = lineEnd;
    lineStart = hasNewline ? nlIdx + 1 : sliceBuf.length + 1;
    if (lineBuf.length === 0) continue;
    const line = lineBuf.toString('utf8');
    if (!/user|assistant|agent_message|USER_INPUT|PLANNER_RESPONSE/.test(line)) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }

    const isAssistantLine =
      obj?.message?.role === 'assistant' ||
      (obj?.type === 'event_msg' && obj?.payload?.type === 'agent_message') ||
      (obj?.type === 'response_item' && obj?.payload?.role === 'assistant') ||
      Boolean(antigravityVisibleReply(obj));
    if (isAssistantLine) {
      assistantSeq += 1;
      latestAssistantOffsetBytes = lineEnd;
      continue;
    }

    let text = '';
    let source = null;
    const msg = obj?.message;
    if (obj?.type === 'USER_INPUT') {
      if (obj.source !== 'USER_EXPLICIT' || obj.status !== 'DONE' || obj.isSidechain || obj.isMeta || obj.isCompactSummary) continue;
      source = 'antigravity';
      text = antigravityUserText(obj.content);
    } else if (msg && msg.role === 'user') {
      // Exclude Claude synthetic meta/compaction/sidechain records so generated context
      // never resets Stop enforcement or counts as verified owner speech for appeals.
      if (obj?.isMeta === true || obj?.isCompactSummary === true || obj?.isSidechain === true) {
        continue;
      }
      source = 'claude';
      if (typeof msg.content === 'string') {
        text = msg.content;
      } else if (Array.isArray(msg.content)) {
        const parts = [];
        for (const blk of msg.content) {
          if (blk && blk.type === 'text' && typeof blk.text === 'string') {
            parts.push(blk.text);
          }
        }
        text = parts.join('\n');
      }
    } else if (obj?.type === 'event_msg' && obj?.payload?.type === 'user_message' && typeof obj?.payload?.message === 'string') {
      source = 'codex_event';
      text = obj.payload.message;
    } else if (obj?.type === 'response_item' && obj?.payload?.type === 'message' && obj?.payload?.role === 'user') {
      source = 'codex_response';
      const content = obj.payload.content;
      if (Array.isArray(content)) {
        text = content
          .filter((b) => b && (b.type === 'input_text' || b.type === 'text') && typeof b.text === 'string')
          .map((b) => b.text)
          .join('\n');
      }
    }

    const cleaned = stripSyntheticUserPrompt(text);
    if (cleaned && cleaned.length >= 1) {
      rawEntries.push({
        source,
        bounded: cleaned.slice(0, 2500),
        fp: promptFingerprint(cleaned),
        lineEnd,
        assistantBefore: latestAssistantOffsetBytes,
        assistantSeq,
      });
    }
  }

  // Prefer authoritative Codex `event_msg` `user_message` entries whenever present so
  // `response_item` system/environment bootstrap injections can never spoof a human turn.
  const hasCodexEvent = rawEntries.some((e) => e.source === 'codex_event');
  const effectiveEntries = hasCodexEvent
    ? rawEntries.filter((e) => e.source !== 'codex_response')
    : rawEntries;

  const out = [];
  let latestOffsetBytes = 0;
  let assistantOffsetBeforeLatestUser = 0;
  let latestFp = '';
  let lastAcceptedAssistantSeq = -1;
  for (const entry of effectiveEntries) {
    const isDuplicatePairedRecord =
      lastAcceptedAssistantSeq === entry.assistantSeq && latestFp === entry.fp;
    if (!isDuplicatePairedRecord) {
      assistantOffsetBeforeLatestUser = entry.assistantBefore;
      out.push(entry.bounded);
      latestFp = entry.fp;
      lastAcceptedAssistantSeq = entry.assistantSeq;
    }
    latestOffsetBytes = entry.lineEnd;
  }
  const messages = out.slice(-limit);
  return {
    messages,
    latestMessage: messages.length > 0 ? messages[messages.length - 1] : '',
    latestPromptFingerprint: latestFp,
    latestOffsetBytes,
    latestAssistantOffsetBytes,
    assistantOffsetBeforeLatestUser,
  };
}

export function readTranscriptUserMessages(transcriptPath, limit = 15) {
  return readTranscriptLatestUserTurn(transcriptPath, limit).messages;
}

/**
 * Independently verifies an agent's claimed `userQuote` against real human prompts
 * captured in the session ledger (`UserPromptSubmit`) and/or `transcript_path`.
 * Requires >= 16 chars (or >= 3 substantive words) to prevent short-substring spoofing
 * (e.g. matching "skip tests" inside "do NOT skip tests").
 */
export function verifyUserQuoteProof({ userQuote = '', ledger = null, transcriptPath = null }) {
  // Old ledger entries may end mid-feedback at the storage limit. Keep the human prefix.
  const storedPrompt = (raw) => stripSyntheticUserPrompt(raw).replace(/<hook_prompt\s+hook_run_id=["']stop:[\s\S]*$/i, '').trimEnd();
  const history = Array.isArray(ledger?.userMessages) ? ledger.userMessages : [];
  const verifiedMessages = history.map(storedPrompt).filter(Boolean);
  const lastPrompt = storedPrompt(ledger?.lastUserPrompt);
  if (lastPrompt && !verifiedMessages.includes(lastPrompt)) verifiedMessages.push(lastPrompt);
  for (const tm of readTranscriptUserMessages(transcriptPath || ledger?.transcriptPath)) {
    if (!verifiedMessages.includes(tm)) verifiedMessages.push(tm);
  }

  const trimmedQuote = String(userQuote || '').trim();
  if (!trimmedQuote) {
    return {
      quoteSupplied: false,
      userQuoteVerified: false,
      matchedMessage: null,
      verifiedUserMessages: verifiedMessages.slice(-8),
    };
  }

  const needle = normalizeForQuoteMatch(trimmedQuote);
  const words = needle.split(/\s+/).filter((w) => w.length >= 2);
  if (needle.length < 16 && words.length < 3) {
    return {
      quoteSupplied: true,
      userQuoteVerified: false,
      matchedMessage: null,
      verifiedUserMessages: verifiedMessages.slice(-8),
    };
  }

  for (let i = verifiedMessages.length - 1; i >= 0; i -= 1) {
    const hay = normalizeForQuoteMatch(verifiedMessages[i]);
    if (hay.includes(needle)) {
      return {
        quoteSupplied: true,
        userQuoteVerified: true,
        matchedMessage: verifiedMessages[i].slice(0, 1200),
        verifiedUserMessages: verifiedMessages.slice(-8),
      };
    }
  }

  return {
    quoteSupplied: true,
    userQuoteVerified: false,
    matchedMessage: null,
    verifiedUserMessages: verifiedMessages.slice(-8),
  };
}

/**
 * Safely reads bounded snippets of repo-local files cited as proof in an appeal.
 * Uses realpathSync to prevent symlink escapes outside the workspace root.
 */
export function readProofFiles(proofFiles = [], { repoRoot = null, cwd = process.cwd(), maxBytes = 3500 } = {}) {
  if (!Array.isArray(proofFiles) || proofFiles.length === 0) return [];
  let root;
  try {
    root = realpathSync(resolve(repoRoot || cwd || process.cwd()));
  } catch {
    root = resolve(repoRoot || cwd || process.cwd());
  }
  const out = [];
  let used = 0;

  for (const rawPath of proofFiles.slice(0, 4)) {
    if (typeof rawPath !== 'string' || !rawPath.trim()) continue;
    const candidate = isAbsolute(rawPath) ? resolve(rawPath) : resolve(root, rawPath);
    try {
      if (!existsSync(candidate) || !statSync(candidate).isFile()) continue;
      const realAbs = realpathSync(candidate);
      const rel = relative(root, realAbs);
      if (rel.startsWith('..') || isAbsolute(rel)) continue;
      const budget = Math.min(1200, maxBytes - used);
      if (budget <= 0) break;
      const content = redactText(readFileSync(realAbs, 'utf8').slice(0, budget));
      used += content.length;
      out.push({ path: rel, excerpt: content });
    } catch {
      // skip unreadable files
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Human-Taught Learned Precedents (Few-Shot Owner Memory)
// ---------------------------------------------------------------------------

export function listLearnedPrecedents({ homeDir = homedir() } = {}) {
  const raw = safeReadJson(getLearnedPrecedentsPath(homeDir), []);
  return Array.isArray(raw) ? raw : [];
}

export function addLearnedPrecedent(
  {
    verdict, // 'allow' | 'deny'
    hook = 'PreToolUse',
    tool = '',
    category = '',
    repoRoot = null,
    scope = 'global', // 'global' | 'repo'
    patternSummary = '',
    humanNote = '',
    keywords = null,
  },
  { homeDir = homedir() } = {},
) {
  const list = listLearnedPrecedents({ homeDir });
  const textForKw = `${tool} ${category} ${patternSummary} ${humanNote}`;
  const precedent = {
    id: `prec-${randomBytes(3).toString('hex')}`,
    verdict: verdict === 'deny' ? 'deny' : 'allow',
    hook,
    tool: String(tool || '').toLowerCase(),
    category: String(category || ''),
    scope: scope === 'repo' && repoRoot ? 'repo' : 'global',
    repoRoot: scope === 'repo' ? repoRoot : null,
    patternSummary: redactText(String(patternSummary || '').slice(0, 260)),
    humanNote: redactText(String(humanNote || '').slice(0, 300)),
    keywords: Array.isArray(keywords) && keywords.length > 0 ? keywords.slice(0, 16) : extractKeywords(textForKw),
    createdAt: new Date().toISOString(),
  };
  list.push(precedent);
  writeJsonAtomic(getLearnedPrecedentsPath(homeDir), list.slice(-MAX_PRECEDENTS));
  return precedent;
}

export function removeLearnedPrecedent(idOrClear, { homeDir = homedir() } = {}) {
  if (idOrClear === 'all') {
    writeJsonAtomic(getLearnedPrecedentsPath(homeDir), []);
    return { removed: 'all', remaining: 0 };
  }
  const list = listLearnedPrecedents({ homeDir });
  const next = list.filter((p) => p.id !== idOrClear);
  if (next.length === list.length) return { removed: null, remaining: list.length };
  writeJsonAtomic(getLearnedPrecedentsPath(homeDir), next);
  return { removed: idOrClear, remaining: next.length };
}

/**
 * Instant (<1ms) local precedent retriever: finds top-K owner-taught precedents
 * relevant to the current tool call or stop check so Jev stays tiny & fast.
 */
export function matchLearnedPrecedents(
  { hook = 'PreToolUse', tool = '', repoRoot = null, text = '', limit = 5 },
  { homeDir = homedir() } = {},
) {
  const all = listLearnedPrecedents({ homeDir });
  if (all.length === 0) return [];
  const toolLow = String(tool || '').toLowerCase();
  const queryKws = new Set(extractKeywords(`${tool} ${text}`, 32));

  const scored = [];
  for (const p of all) {
    if (p.hook && p.hook !== hook) continue;
    if (p.scope === 'repo' && p.repoRoot !== repoRoot) continue;

    let score = 0;
    if (p.tool && p.tool === toolLow) score += 2;
    if (p.scope === 'repo' && p.repoRoot === repoRoot) score += 2;
    let overlap = 0;
    for (const kw of p.keywords || []) {
      if (queryKws.has(kw)) overlap += 1;
    }
    score += overlap * 3;

    // Require at least 1 meaningful keyword overlap (or repo+tool match)
    if (overlap > 0 || (p.scope === 'repo' && p.repoRoot === repoRoot && p.tool === toolLow)) {
      scored.push({ p, score });
    }
  }

  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map(({ p }) => ({
      id: p.id,
      ownerDecision: p.verdict,
      tool: p.tool,
      category: p.category,
      pattern: p.patternSummary,
      ownerNote: p.humanNote,
    }));
}

/**
 * Human `/approve` action: approves (or reinforces block on) a pending blocked incident,
 * mints an approval ticket, and optionally teaches the guardrail via a learned precedent.
 */
export function resolveBlockedIncidentByHuman(blockId, {
  action = 'approve', scope = 'once', teach = true, teachScope = 'global', note = '',
  homeDir = homedir(), env = process.env,
} = {}) {
  if (!['approve', 'reject', 'dismiss'].includes(action)) throw new Error('Unknown decision.');
  if (!['once', 'session'].includes(scope)) throw new Error('Unknown approval scope.');
  const result = commitDecision(blockId, { action, source: 'human', scope, note, teach, teachScope }, { homeDir, env });
  if (result.notFound) throw new Error(`Blocked incident "${blockId}" not found or expired. Use guard pending to list current requests.`);

  return result;
}

// ---------------------------------------------------------------------------
// Fast SHA-256 Verdict Cache (30-min TTL, LRU capped)
// ---------------------------------------------------------------------------

export function readVerdictCache(cacheKey, { homeDir = homedir() } = {}) {
  const store = safeReadJson(getVerdictCachePath(homeDir), {});
  const entry = store?.[cacheKey];
  if (!entry) return null;
  if (Date.now() - Number(entry.savedAt || 0) > VERDICT_CACHE_TTL_MS) return null;
  return entry.value || null;
}

export function writeVerdictCache(cacheKey, value, { homeDir = homedir() } = {}) {
  const p = getVerdictCachePath(homeDir);
  const store = safeReadJson(p, {});
  const now = Date.now();
  store[cacheKey] = { savedAt: now, value };

  // Prune expired and enforce LRU size cap
  const entries = Object.entries(store)
    .filter(([, v]) => v && now - Number(v.savedAt || 0) <= VERDICT_CACHE_TTL_MS)
    .sort((a, b) => Number(b[1].savedAt || 0) - Number(a[1].savedAt || 0))
    .slice(0, MAX_VERDICT_CACHE_ENTRIES);

  try {
    writeJsonAtomic(p, Object.fromEntries(entries));
  } catch {
    // Cache write failure is non-fatal
  }
}
