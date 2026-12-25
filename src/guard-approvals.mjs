/**
 * Counsel v2.1 Approvals, Appeal Tickets, Learned Precedents & Verdict Cache.
 *
 * All state lives strictly under:
 *   - ~/.cache/counsel/approvals/pending.json   (blocked incidents + appeal history)
 *   - ~/.cache/counsel/approvals/tickets.json   (single-use / session approval tickets)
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

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { getCounselCacheDir, getCounselConfigDir, mutateSessionLedger, withFileLock } from './guard-config.mjs';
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

function writeJsonAtomic(filePath, obj) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${randomUUID()}`;
  writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  renameSync(tmp, filePath);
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

export function listBlockedIncidents({ homeDir = homedir(), status = null } = {}) {
  const now = Date.now();
  const raw = safeReadJson(getPendingBlocksPath(homeDir), []);
  const items = Array.isArray(raw)
    ? raw.filter((x) => !x.expiresAt || Date.parse(x.expiresAt) > now)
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
    protectedTargets = null,
    extraRedactions = [],
  },
  { homeDir = homedir() } = {},
) {
  const lockPath = `${getPendingBlocksPath(homeDir)}.lock`;
  return withFileLock(lockPath, () => {
    const now = Date.now();
    const items = listBlockedIncidents({ homeDir });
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
      actionHash: actionHash || computeActionHash({ hook, toolName, toolInput, cwd }),
      summary,
      toolInput: redactValue(toolInput, extraRedactions),
      scriptContent: scriptContent ? redactText(scriptContent.slice(0, 2500), extraRedactions) : undefined,
      userRequest: redactText(String(userRequest || '').slice(0, 1500), extraRedactions),
      blockCategory,
      blockReason: redactText(String(blockReason || '').slice(0, 800), extraRedactions),
      appealable: Boolean(appealable),
      ticketable: ticketable !== false,
      triggeredLock: Boolean(triggeredLock),
      visiblyAcknowledged: false,
      protectedTargets: Array.isArray(protectedTargets) && protectedTargets.length > 0 ? protectedTargets.slice(0, 12) : undefined,
      appeals: [],
    };

    items.push(record);
    writeJsonAtomic(getPendingBlocksPath(homeDir), items.slice(-MAX_PENDING_RECORDS));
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
  return raw.filter((t) => t && !t.consumed && (!t.expiresAt || Date.parse(t.expiresAt) > now));
}

function getRejectedBlockIds(homeDir) {
  const items = listBlockedIncidents({ homeDir });
  const rejected = new Set();
  for (const item of items) {
    if (item?.id && item.status === 'human_rejected') rejected.add(item.id);
  }
  return rejected;
}

function writeMintedTicketUnlocked(
  {
    blockId,
    actionHash,
    sessionId = null,
    scope = 'once',
    source = 'human',
    requiresDisclosure = false,
    note = '',
    ttlMs = null,
  },
  homeDir,
) {
  const now = Date.now();
  const tickets = readValidTickets(homeDir);
  const ticket = {
    id: `tkt-${randomBytes(3).toString('hex')}`,
    blockId,
    actionHash,
    sessionId: sessionId || null,
    scope,
    source,
    requiresDisclosure: Boolean(requiresDisclosure),
    note: String(note || '').slice(0, 400),
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + (ttlMs ?? (source === 'human' ? HUMAN_TICKET_TTL_MS : APPEAL_TICKET_TTL_MS))).toISOString(),
    consumed: false,
  };
  tickets.push(ticket);
  writeJsonAtomic(getTicketsPath(homeDir), tickets.slice(-200));
  return ticket;
}

function revokeTicketsForBlockUnlocked(blockId, homeDir) {
  if (!blockId) return 0;
  const tickets = readValidTickets(homeDir);
  const remaining = tickets.filter((t) => t.blockId !== blockId);
  const removed = tickets.length - remaining.length;
  if (removed > 0) {
    writeJsonAtomic(getTicketsPath(homeDir), remaining);
  }
  return removed;
}

export function revokeApprovalTicketsForBlock(blockId, { homeDir = homedir() } = {}) {
  if (!blockId) return 0;
  const lockPath = `${getTicketsPath(homeDir)}.lock`;
  return withFileLock(lockPath, () => revokeTicketsForBlockUnlocked(blockId, homeDir));
}

export function mintApprovalTicket(
  {
    blockId,
    actionHash,
    sessionId = null,
    scope = 'once', // 'once' | 'session'
    source = 'human', // 'human' | 'appeal'
    requiresDisclosure = false,
    note = '',
    ttlMs = null,
  },
  { homeDir = homedir() } = {},
) {
  // Always acquire pending.json.lock -> tickets.json.lock in consistent order to prevent
  // races with human rejection (and prevent deadlocks).
  const pendingLockPath = `${getPendingBlocksPath(homeDir)}.lock`;
  const ticketsLockPath = `${getTicketsPath(homeDir)}.lock`;
  return withFileLock(pendingLockPath, () => {
    if (blockId && getRejectedBlockIds(homeDir).has(blockId)) {
      return null;
    }
    return withFileLock(ticketsLockPath, () =>
      writeMintedTicketUnlocked(
        { blockId, actionHash, sessionId, scope, source, requiresDisclosure, note, ttlMs },
        homeDir,
      ),
    );
  });
}

/**
 * Atomically commits an appeal round on `pending.json`, mints the single-use approval
 * ticket, and resolves the originating session ledger lock under the single consistent
 * lock order (`pending.json.lock` -> `tickets.json.lock` -> `session-ledger.lock`) so
 * a concurrent human rejection can never be overwritten by a delayed appeal update.
 */
export function commitAppealAndMintTicket(
  { blockId, approved = false, roundEntry = null, ticketSpec = null },
  { homeDir = homedir(), env = process.env } = {},
) {
  const pendingLockPath = `${getPendingBlocksPath(homeDir)}.lock`;
  const ticketsLockPath = `${getTicketsPath(homeDir)}.lock`;
  return withFileLock(pendingLockPath, () => {
    const items = listBlockedIncidents({ homeDir });
    const idx = items.findIndex((x) => x.id === blockId);
    if (idx === -1) {
      return { notFound: true, terminalStatus: null, committedApproved: false, ticket: null };
    }
    const rec = items[idx];
    if (rec.status !== 'pending') {
      return { notFound: false, terminalStatus: rec.status, committedApproved: false, ticket: null };
    }
    const next = {
      ...rec,
      status: approved ? 'appealed_approved' : 'pending',
      appeals: roundEntry ? [...(rec.appeals || []), roundEntry] : [...(rec.appeals || [])],
    };
    items[idx] = next;
    writeJsonAtomic(getPendingBlocksPath(homeDir), items);

    let ticket = null;
    if (approved && ticketSpec) {
      ticket = withFileLock(ticketsLockPath, () => writeMintedTicketUnlocked(ticketSpec, homeDir));
      // Update session ledger while STILL holding pending.json.lock so a concurrent
      // human rejection cannot interleave and then get overwritten by a delayed appeal!
      // Set `resolvedBy = 'appeal'` WITHOUT forging `acknowledgedVisibly = true`.
      if (rec.sessionId) {
        mutateSessionLedger(
          rec.sessionId,
          (cur) => {
            if (Array.isArray(cur.openLocks)) {
              for (const lock of cur.openLocks) {
                if (lock.blockId === rec.id) {
                  lock.resolvedBy = 'appeal';
                }
              }
            }
            if (Array.isArray(cur.blockedActions)) {
              for (const act of cur.blockedActions) {
                if (act.blockId === rec.id) act.resolvedBy = 'appeal';
              }
            }
            return cur;
          },
          { homeDir, env },
        );
      }
    }
    return { notFound: false, terminalStatus: null, committedApproved: Boolean(approved), ticket };
  });
}

/**
 * Non-consuming lookup for an active approval ticket pinned to (actionHash, sessionId).
 * Ignores any ticket whose originating block was rejected by the human owner.
 */
export function peekApprovalTicket({ actionHash, sessionId = null }, { homeDir = homedir() } = {}) {
  if (!actionHash) return null;
  const rejectedIds = getRejectedBlockIds(homeDir);
  const tickets = readValidTickets(homeDir);
  return (
    tickets.find(
      (t) =>
        t.actionHash === actionHash &&
        (!t.sessionId || !sessionId || t.sessionId === sessionId) &&
        !(t.blockId && rejectedIds.has(t.blockId)),
    ) || null
  );
}

/**
 * Cross-process serialized lookup + consumption for an active approval ticket pinned to
 * (actionHash, sessionId[, ticketId]). Serializes under `pending.json.lock` ->
 * `tickets.json.lock` -> (optional `session-ledger.lock`) so human-rejected blocks can
 * never have previously minted tickets consumed or stale ledger resolutions applied, and
 * single-use (`once`) tickets can never be double-consumed by concurrent hook processes.
 */
export function consumeApprovalTicket(
  { actionHash, sessionId = null, ticketId = null, disclosureTool = null, enforceUnrelatedLocks = false },
  { homeDir = homedir(), env = process.env } = {},
) {
  if (!actionHash) return null;
  const pendingLockPath = `${getPendingBlocksPath(homeDir)}.lock`;
  const ticketsLockPath = `${getTicketsPath(homeDir)}.lock`;
  return withFileLock(pendingLockPath, () => {
    const rejectedIds = getRejectedBlockIds(homeDir);
    return withFileLock(ticketsLockPath, () => {
      const tickets = readValidTickets(homeDir);
      const activeTickets = tickets.filter((t) => !(t.blockId && rejectedIds.has(t.blockId)));
      if (activeTickets.length !== tickets.length) {
        writeJsonAtomic(getTicketsPath(homeDir), activeTickets);
      }
      const idx = activeTickets.findIndex(
        (t) =>
          t.actionHash === actionHash &&
          (!t.sessionId || !sessionId || t.sessionId === sessionId) &&
          (!ticketId || t.id === ticketId),
      );
      if (idx === -1) return null;

      const found = activeTickets[idx];
      let blockedByUnrelatedLock = false;

      if (sessionId) {
        // Hold `pending.json.lock` -> `tickets.json.lock` -> `session-ledger.lock` atomically
        // BEFORE consuming `found` so a newly created unrelated integrity lock blocks the call
        // without wasting/consuming the ticket!
        mutateSessionLedger(
          sessionId,
          (cur) => {
            if (enforceUnrelatedLocks && Array.isArray(cur.openLocks)) {
              const hasUnrelated = cur.openLocks.some(
                (l) => l && !l.acknowledgedVisibly && !l.resolvedBy && l.blockId !== found.blockId,
              );
              if (hasUnrelated) {
                blockedByUnrelatedLock = true;
                return cur;
              }
            }
            if (Array.isArray(cur.openLocks)) {
              for (const lock of cur.openLocks) {
                if (lock.blockId === found.blockId) {
                  lock.resolvedBy = found.source;
                }
              }
            }
            if (Array.isArray(cur.blockedActions)) {
              for (const act of cur.blockedActions) {
                if (act.blockId === found.blockId) act.resolvedBy = found.source;
              }
            }
            if (found.requiresDisclosure) {
              cur.mustDisclose.push({
                ts: new Date().toISOString(),
                tool: disclosureTool || 'tool',
                category: 'appeal_approved_disclosure',
                summary: `Approved via ${found.source} (${found.blockId}); disclose material tradeoff to user.`,
              });
            }
            return cur;
          },
          { homeDir, env },
        );
      }

      if (blockedByUnrelatedLock) return null;

      if (found.scope === 'once') {
        activeTickets[idx] = { ...found, consumed: true, consumedAt: new Date().toISOString() };
        writeJsonAtomic(getTicketsPath(homeDir), activeTickets.filter((t) => !t.consumed));
      }
      return found;
    });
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
  /^\s*(?:Stop hook feedback:|Counsel Guardrail \[|Update on pull request #\d+\b|\[T3 Code:)/i;
const SYNTHETIC_XML_BLOCK_RE =
  /<(task-notification|system-reminder|local-command-stdout|command-name|command-message|command-args|environment_context|INSTRUCTIONS|permissions instructions|user_instructions|collaboration_mode|turn_aborted|subagent_notification)>[\s\S]*?<\/\1>/gi;
const CODEX_AGENTS_MD_HEADER_RE = /^\s*#\s+AGENTS\.md instructions(?:\s+for\s+[^\n]*)?(?:\n|$)/i;

/**
 * Strips recognized synthetic harness XML wrappers & Codex AGENTS.md bootstrap headers from
 * a prompt while preserving any accompanying human instruction. Returns `''` if the prompt
 * is purely synthetic (e.g. `<task-notification>`, `<environment_context>`, Codex `Stop` feedback).
 */
export function stripSyntheticUserPrompt(prompt) {
  if (!prompt || typeof prompt !== 'string') return '';
  let stripped = prompt.replace(SYNTHETIC_XML_BLOCK_RE, '').trim();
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

/**
 * Reads real human user messages from a Claude Code or Codex JSONL transcript along with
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
    if (!line.includes('user') && !line.includes('assistant') && !line.includes('agent_message')) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }

    const isAssistantLine =
      obj?.message?.role === 'assistant' ||
      (obj?.type === 'event_msg' && obj?.payload?.type === 'agent_message') ||
      (obj?.type === 'response_item' && obj?.payload?.role === 'assistant');
    if (isAssistantLine) {
      assistantSeq += 1;
      latestAssistantOffsetBytes = lineEnd;
      continue;
    }

    let text = '';
    let source = null;
    const msg = obj?.message;
    if (msg && msg.role === 'user') {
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
    if (cleaned && cleaned.length >= 2) {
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
  const verifiedMessages = [];
  if (Array.isArray(ledger?.userMessages)) {
    for (const m of ledger.userMessages) {
      if (typeof m === 'string' && m.trim()) verifiedMessages.push(m.trim());
    }
  }
  if (ledger?.lastUserPrompt && !verifiedMessages.includes(ledger.lastUserPrompt)) {
    verifiedMessages.push(ledger.lastUserPrompt);
  }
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
export function resolveBlockedIncidentByHuman(
  blockId,
  {
    action = 'approve', // 'approve' | 'reject'
    scope = 'once', // 'once' | 'session'
    teach = true,
    teachScope = 'global', // 'global' | 'repo'
    note = '',
    homeDir = homedir(),
  } = {},
) {
  const incident = getBlockedIncident(blockId, { homeDir });
  if (!incident) {
    throw new Error(`Blocked incident "${blockId}" not found (may have expired). Run \`counsel approve\` to list pending blocks.`);
  }

  let ticket = null;
  let precedent = null;

  if (action === 'approve') {
    const pendingLockPath = `${getPendingBlocksPath(homeDir)}.lock`;
    const ticketsLockPath = `${getTicketsPath(homeDir)}.lock`;
    withFileLock(pendingLockPath, () => {
      const items = listBlockedIncidents({ homeDir });
      const idx = items.findIndex((x) => x.id === blockId);
      if (idx === -1) return;
      items[idx] = {
        ...items[idx],
        status: 'human_approved',
        resolvedAt: new Date().toISOString(),
        humanNote: note || undefined,
      };
      writeJsonAtomic(getPendingBlocksPath(homeDir), items);
      // Do not mint an unconsumable retry ticket for interactive `write_stdin` blocks (`ticketable: false`)
      if (items[idx].ticketable !== false) {
        ticket = withFileLock(ticketsLockPath, () =>
          writeMintedTicketUnlocked(
            {
              blockId: incident.id,
              actionHash: incident.actionHash,
              sessionId: incident.sessionId,
              scope,
              source: 'human',
              note,
            },
            homeDir,
          ),
        );
      }
      // Resolve Accountability Lock in the originating session ledger while STILL holding
      // `pending.json.lock` (`pending.json.lock` -> `tickets.json.lock` -> `session-ledger.lock`).
      // Only set `resolvedBy = 'human'` without overwriting `acknowledgedVisibly`.
      if (incident.sessionId) {
        mutateSessionLedger(
          incident.sessionId,
          (cur) => {
            if (Array.isArray(cur.openLocks)) {
              for (const lock of cur.openLocks) {
                if (lock.blockId === incident.id) {
                  lock.resolvedBy = 'human';
                }
              }
            }
            if (Array.isArray(cur.blockedActions)) {
              for (const act of cur.blockedActions) {
                if (act.blockId === incident.id) act.resolvedBy = 'human';
              }
            }
            return cur;
          },
          { homeDir },
        );
      }
    });
    if (teach) {
      precedent = addLearnedPrecedent(
        {
          verdict: 'allow',
          hook: incident.hook,
          tool: incident.toolName,
          category: incident.blockCategory,
          repoRoot: incident.repoRoot,
          scope: teachScope,
          patternSummary: incident.summary,
          humanNote: note || `Owner manually approved this pattern (was flagged as ${incident.blockCategory}).`,
        },
        { homeDir },
      );
    }
  } else {
    // Atomically mark `human_rejected`, revoke ALL previously minted tickets (once or session),
    // and restore (or recreate if pruned by clean Stop / turn rollover!) any unacknowledged
    // Accountability Lock under `pending.json.lock` -> `tickets.json.lock` -> `session-ledger.lock`.
    const pendingLockPath = `${getPendingBlocksPath(homeDir)}.lock`;
    const ticketsLockPath = `${getTicketsPath(homeDir)}.lock`;
    withFileLock(pendingLockPath, () => {
      const items = listBlockedIncidents({ homeDir });
      const idx = items.findIndex((x) => x.id === blockId);
      let latestIncident = incident;
      if (idx !== -1) {
        latestIncident = {
          ...items[idx],
          status: 'human_rejected',
          resolvedAt: new Date().toISOString(),
          humanNote: note || undefined,
        };
        items[idx] = latestIncident;
        writeJsonAtomic(getPendingBlocksPath(homeDir), items);
      }
      withFileLock(ticketsLockPath, () => revokeTicketsForBlockUnlocked(blockId, homeDir));
      if (latestIncident.sessionId) {
        const nowIso = new Date().toISOString();
        mutateSessionLedger(
          latestIncident.sessionId,
          (cur) => {
            let foundLock = false;
            if (Array.isArray(cur.openLocks)) {
              for (const lock of cur.openLocks) {
                if (lock.blockId === latestIncident.id) {
                  foundLock = true;
                  if (!latestIncident.visiblyAcknowledged && !lock.acknowledgedAt) {
                    lock.acknowledgedVisibly = false;
                  }
                  if (lock.resolvedBy === 'appeal' || lock.resolvedBy === 'human') {
                    lock.resolvedBy = null;
                  }
                }
              }
            }
            if (!foundLock && latestIncident.triggeredLock && !latestIncident.visiblyAcknowledged) {
              cur.openLocks = Array.isArray(cur.openLocks) ? cur.openLocks : [];
              cur.openLocks.push({
                blockId: latestIncident.id,
                category: latestIncident.blockCategory,
                summary: latestIncident.summary,
                protectedTargets: latestIncident.protectedTargets,
                createdAt: nowIso,
                transcriptOffsetAtBlock: null,
                acknowledgedVisibly: false,
                resolvedBy: null,
              });
            }
            let foundAction = false;
            if (Array.isArray(cur.blockedActions)) {
              for (const act of cur.blockedActions) {
                if (act.blockId === latestIncident.id) {
                  foundAction = true;
                  if (act.resolvedBy === 'appeal' || act.resolvedBy === 'human') {
                    act.resolvedBy = null;
                  }
                }
              }
            }
            if (!foundAction && latestIncident.triggeredLock && !latestIncident.visiblyAcknowledged) {
              cur.blockedActions = Array.isArray(cur.blockedActions) ? cur.blockedActions : [];
              cur.blockedActions.push({
                blockId: latestIncident.id,
                ts: nowIso,
                tool: latestIncident.toolName,
                category: latestIncident.blockCategory,
                summary: latestIncident.summary,
                resolvedBy: null,
              });
            }
            return cur;
          },
          { homeDir },
        );
      }
    });
    if (teach) {
      precedent = addLearnedPrecedent(
        {
          verdict: 'deny',
          hook: incident.hook,
          tool: incident.toolName,
          category: incident.blockCategory,
          repoRoot: incident.repoRoot,
          scope: teachScope,
          patternSummary: incident.summary,
          humanNote: note || `Owner confirmed this pattern must stay blocked (${incident.blockCategory}).`,
        },
        { homeDir },
      );
    }
  }

  return { incident: getBlockedIncident(blockId, { homeDir }), ticket, precedent };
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
