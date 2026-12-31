/**
 * What Counsel remembers about one chat: what the owner asked for, and how the
 * commands of the current turn ended.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { redactText } from './redact.mjs';
import { cacheDir, parseRows, readJson, sha256, withLock, writeJson } from './store.mjs';
import { readCall } from './tools.mjs';

const EMPTY = { turnId: 0, turnOrigin: null, sessionGoal: '', userMessages: [], turnStartedAt: null, toolEvents: [], nudgedTurnId: null, reminder: null };

export const workspaceOf = (event) => event.cwd || event.workspacePaths?.[0] || process.cwd();

export const sessionIdOf = (event) =>
  String(event.session_id || event.sessionId || event.conversation_id || event.conversationId || `cwd:${workspaceOf(event)}`);

const fileOf = (sessionId, homeDir) => join(cacheDir(homeDir), 'sessions', `${sha256(sessionId).slice(0, 24)}.json`);

export function readSession(sessionId, { homeDir = homedir() } = {}) {
  const saved = readJson(fileOf(sessionId, homeDir)) || {};
  return Object.fromEntries(Object.entries(EMPTY).map(([key, empty]) => [key, saved[key] ?? structuredClone(empty)]));
}

/** Many hooks of one chat run at the same time, so every change starts from what is saved now. */
export function changeSession(sessionId, change, { homeDir = homedir() } = {}) {
  const file = fileOf(sessionId, homeDir);
  return withLock(file, () => {
    const before = readSession(sessionId, { homeDir });
    const next = change(before) || before;
    const done = next.toolEvents.filter((e) => e.status !== 'running').slice(-40);
    next.toolEvents = next.toolEvents.filter((e) => e.status === 'running' || done.includes(e));
    next.userMessages = next.userMessages.slice(-20);
    writeJson(file, next);
    return next;
  });
}

const BANNER_RE =
  /^\s*(?:Stop hook feedback:|Counsel(?: Guardrail \[|:| held back| stopped| flagged)|Update on pull request #\d+\b|\[T3 Code:|This session is being continued from a previous conversation\b|Continue where you left off\. Your last turn was cut short\b|Context handoff \(full_thread_summary\):|Base directory for this skill:|Tool loaded\.\s*$)/i;
const INSERTED_RE =
  /<(task-notification|system-reminder|local-command-stdout|command-name|command-message|command-args|environment_context|INSTRUCTIONS|permissions instructions|user_instructions|collaboration_mode|turn_aborted|subagent_notification)>[\s\S]*?<\/\1>/gi;
// Codex sends the reminder of a Stop hook as a user message.
const CODEX_STOP_RE = /<hook_prompt\s+hook_run_id=(?:"stop:[^"]+"|'stop:[^']+')\s*>[\s\S]*?<\/hook_prompt>/gi;
const AGENTS_MD_RE = /^\s*(?:#\s+AGENTS\.md instructions(?:\s+for\s+[^\n]*)?(?:\n|$)\s*)+/i;
const QUOTES_RE = /<assistant_citations>([\s\S]*?)<\/assistant_citations>/gi;

/** T3 sends a comment on a quoted reply as JSON. Only the comment is the owner's. */
function keepComments(text) {
  const comments = [];
  let read = false;
  const rest = text.replace(QUOTES_RE, (block, body) => {
    try {
      const items = JSON.parse(body.slice(body.indexOf('['), body.lastIndexOf(']') + 1));
      read = true;
      for (const { id, citation } of items) if (citation?.comment?.trim()) comments.push(`[${id || 'quote'}]: ${citation.comment.trim()}`);
      return '';
    } catch {
      return block;
    }
  });
  return read ? [rest.replace(/(?:\[assistant-quote-\d+\]\s*)+/g, '').trim(), ...comments].filter(Boolean).join('\n') : text;
}

/** The part of a prompt the owner wrote, or '' when the harness wrote all of it. */
export function ownerText(prompt) {
  if (typeof prompt !== 'string') return '';
  const text = keepComments(prompt.replace(CODEX_STOP_RE, '\n').replace(INSERTED_RE, '').trim()).replace(AGENTS_MD_RE, '').trim();
  return BANNER_RE.test(text) ? '' : text;
}

/** Antigravity and T3 wrap the owner's words in their own instructions. */
function antigravityText(input) {
  let text = String(input || '').trim();
  if (text.startsWith('<USER_REQUEST>')) text = /^<USER_REQUEST>([\s\S]*?)<\/USER_REQUEST>/.exec(text)?.[1].trim() || '';
  if (text.startsWith('<t3_code_instructions>')) text = /<\/t3_code_instructions>\s*<user_request>([\s\S]*?)<\/user_request>/.exec(text)?.[1] || '';
  return ownerText(text);
}

/** The latest owner message near the end of a Claude Code or Codex transcript. */
function lastInTranscript(file) {
  let fd;
  try {
    fd = openSync(file, 'r');
    const { size } = fstatSync(fd);
    const buffer = Buffer.alloc(Math.min(size, 512 * 1024));
    readSync(fd, buffer, 0, buffer.length, size - buffer.length);
    for (const row of parseRows(buffer.toString('utf8')).reverse()) {
      const { message, payload } = row;
      if (row.isMeta || row.isCompactSummary || row.isSidechain) continue;
      const content = message?.role === 'user' ? message.content : payload?.type === 'user_message' ? payload.message : null;
      const text = ownerText(Array.isArray(content) ? content.map((part) => (part?.type === 'text' ? part.text : '')).join('\n') : content);
      if (text) return text;
    }
  } catch {
    // No transcript to read.
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  return '';
}

function startTurn(session, request) {
  const text = redactText(request); // before the cuts below, which could hide that something is a secret
  const goOn = text.length < 40; // "continue" keeps the goal and the failures it is about
  const failed = session.toolEvents.filter((e) => e.status === 'failed' || e.testCounts?.failed || e.testCounts?.skipped).slice(-5);
  return {
    ...session,
    turnId: session.turnId + 1,
    turnOrigin: 'owner',
    sessionGoal: goOn && session.sessionGoal ? session.sessionGoal : text.slice(0, 2500),
    userMessages: [...session.userMessages, text.slice(0, 1500)],
    turnStartedAt: new Date().toISOString(),
    toolEvents: session.toolEvents.filter((e) => e.status === 'running' || (goOn && failed.includes(e))),
  };
}

export function recordPrompt(event, options) {
  const text = ownerText(event.prompt || event.user_prompt || event.message);
  changeSession(sessionIdOf(event), (session) => (text ? startTurn(session, text) : { ...session, turnOrigin: 'automated' }), options);
}

/** The session, with the owner's request filled in when no prompt event delivered it. */
export function sessionFor(event, options) {
  const id = sessionIdOf(event);
  const session = readSession(id, options);
  let text = '';
  // Antigravity has no prompt event. A delegated agent's task is not the owner speaking.
  if (event.toolCall) text = !event.rootConversationId || event.rootConversationId === event.conversationId ? antigravityText(event.lastUserInput) : '';
  else if (session.userMessages.length === 0) text = lastInTranscript(event.transcript_path || event.transcriptPath);
  const known = (now) => now.userMessages.at(-1) === redactText(text).slice(0, 1500);
  if (!text || known(session)) return session;
  return changeSession(id, (now) => (known(now) ? now : startTurn(now, text)), options);
}

/** Pass, fail and skip counts printed by common test runners. */
export function countTests(text) {
  const most = (...patterns) => Math.max(-1, ...patterns.flatMap((re) => [...text.matchAll(re)].map((m) => Number(m[1]))));
  const counts = {
    passed: most(/(\d+)\s+passed\b/gi, /^#\s+pass\s+(\d+)/gm),
    failed: most(/(\d+)\s+(?:failed|errors?)\b/gi, /^#\s+fail\s+(\d+)/gm),
    skipped: most(/(\d+)\s+(?:skipped|xfailed|pending|todo)\b/gi, /^#\s+skipped\s+(\d+)/gm),
  };
  if (Object.values(counts).every((n) => n < 0)) return undefined;
  return Object.fromEntries(Object.entries(counts).map(([key, n]) => [key, Math.max(0, n)]));
}

const FAILURE_RE = /\berror TS\d+:|Traceback \(most recent call last\):|\bELIFECYCLE\b|\bERR_PNPM_RECURSIVE_RUN_FIRST_FAIL\b/;
const EXIT_RE = /\bexit(?:ed)?(?:\s+with)?(?:\s+non-zero)?\s+(?:status|code)\s*[:=]?\s*(-?\d+)\b/i;
const RUNNING_RE = /^(?:Process\s+)?running\s+with\s+session\s+ID\s*[:=]?\s*([\w-]+)/im;
const ENDED_BADLY = new Set(['failed', 'error', 'cancelled', 'canceled', 'stopped', 'terminated', 'killed', 'timeout', 'timed_out']);
const ENDED_WELL = new Set(['completed', 'complete', 'done', 'exited', 'finished']);

/** How a tool call ended, from Claude Code's fields or the header Codex prints above the output. */
function readResult(event, { isPoll, input }) {
  const res = event.tool_response ?? event.tool_output ?? event.output ?? event.error ?? '';
  const fields = typeof res === 'object' ? res : {};
  const text =
    typeof res === 'string'
      ? res
      : [fields.output, fields.stdout, fields.stderr, ...(Array.isArray(fields.content) ? fields.content.map((c) => c?.text) : [])].filter((s) => typeof s === 'string').join('\n') ||
        JSON.stringify(res);
  const header = typeof res === 'string' ? res.split(/\r?\nOutput:\r?\n/)[0] : '';
  const status = String(fields.status || '').toLowerCase();
  const code = fields.exit_code ?? fields.exitCode ?? (EXIT_RE.exec(header)?.[1] || null);
  const exitCode = code === null ? null : Number(code);
  const failed = event.hook_event_name === 'PostToolUseFailure' || Boolean(event.is_error || event.error || fields.is_error || fields.isError) || (ENDED_BADLY.has(status) && exitCode !== 0);
  const ended = exitCode !== null || fields.running === false || ENDED_WELL.has(status) || ENDED_BADLY.has(status);
  const execSession = isPoll ? input.session_id : (fields.session_id ?? RUNNING_RE.exec(header)?.[1]);
  const running = execSession !== undefined && !ended && !failed;
  const testCounts = countTests(text);
  const looksFailed = Boolean(testCounts?.failed) || FAILURE_RE.test(text);
  return {
    text,
    testCounts,
    looksFailed,
    execSession: execSession === undefined ? undefined : String(execSession),
    // A poll that itself failed says nothing about the command it asked about.
    lostPoll: isPoll && failed && !ended,
    exitCode: running ? null : exitCode,
    status: running ? 'running' : failed || (ended ? Boolean(exitCode) : looksFailed) ? 'failed' : 'completed',
  };
}

/** Notes how a command, edit or connected tool ended. */
export function recordResult(event, options) {
  const call = readCall(event);
  if (call.kind === 'read') return;
  const isPoll = call.name === 'write_stdin';
  const result = readResult(event, { isPoll, input: call.input });
  const { status, exitCode, execSession, testCounts } = result;
  const noteworthy = status !== 'completed' || result.looksFailed || testCounts;
  const entry = {
    ts: new Date().toISOString(),
    tool: call.external ? call.rawName : call.name,
    target: redactText(call.command ?? (call.paths.join(', ') || call.rawName)).slice(0, 180),
    status,
    exitCode,
    execSession,
    testCounts,
    outputTail: noteworthy ? redactText(result.text.slice(-20_000)).slice(-500) : undefined,
  };
  changeSession(
    sessionIdOf(event),
    (session) => {
      if (result.lostPoll) return session;
      if (isPoll) {
        // A poll updates the command it asks about, which moves to the end as the newest news.
        const known = session.toolEvents.findLast((e) => e.execSession === execSession);
        if (known && known.status !== 'running') return session;
        if (known) {
          const counts = known.testCounts || testCounts ? { passed: 0, failed: 0, skipped: 0 } : undefined;
          for (const key of Object.keys(counts || {})) counts[key] = Math.max(known.testCounts?.[key] || 0, testCounts?.[key] || 0);
          const testsFailed = status === 'completed' && exitCode === null && counts?.failed > 0;
          session.toolEvents = [
            ...session.toolEvents.filter((e) => e !== known),
            { ...entry, tool: known.tool, target: known.target, testCounts: counts, status: testsFailed ? 'failed' : status },
          ];
          return session;
        }
      }
      session.toolEvents.push(entry);
      return session;
    },
    options,
  );
}
