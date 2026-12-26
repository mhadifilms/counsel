#!/usr/bin/env node
/**
 * Ultra-fast dedicated hook entrypoint for Counsel v2.1.
 *
 * Avoids loading CLI/MCP/verifier modules on hot hook invocations:
 *   1. Tries warm local Unix-socket daemon (~/.cache/counsel/guard.sock) with 25ms timeout.
 *   2. Uses the same guard in process if the daemon is absent or predates the approval code.
 */

import { statSync } from 'node:fs';
import { connect } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';

function parseFlags(argv) {
  let eventName = null;
  let client = null;
  let pushGateOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--event' && argv[i + 1]) {
      eventName = argv[i + 1];
      i += 1;
    } else if (argv[i] === '--client' && argv[i + 1]) {
      client = argv[i + 1];
      i += 1;
    } else if (argv[i] === '--push-gate-only') {
      pushGateOnly = true;
    }
  }
  return { eventName, client, pushGateOnly };
}

function tryWarmDaemon(sockPath, payload) {
  // Decide before sending the event. An old daemon cannot consume newer
  // approval records and replaying the same event locally would race it.
  try {
    const socket = statSync(sockPath, { throwIfNoEntry: false });
    if (!socket) return Promise.resolve({ hit: false, reason: 'no_socket' });
    const approvals = statSync(new URL('../src/guard-approvals.mjs', import.meta.url));
    if (socket.mtimeMs < approvals.ctimeMs) return Promise.resolve({ hit: false, reason: 'stale_daemon' });
  } catch {
    return Promise.resolve({ hit: false, reason: 'stat_error' });
  }
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      resolve(v);
    };
    const sock = connect(sockPath);
    let connected = false;
    const chunks = [];
    const cTimer = setTimeout(() => {
      if (!connected) {
        sock.destroy();
        finish({ hit: false, reason: 'connect_timeout' });
      }
    }, 250);
    const rTimer = setTimeout(() => {
      sock.destroy();
      finish({ hit: false, reason: 'response_timeout' });
    }, 12_000);

    sock.on('connect', () => {
      connected = true;
      clearTimeout(cTimer);
      sock.end(`${JSON.stringify(payload)}\n`);
    });
    sock.on('data', (c) => chunks.push(c));
    sock.on('end', () => {
      clearTimeout(cTimer);
      clearTimeout(rTimer);
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed.ok === false) {
          finish({ hit: false, reason: 'daemon_error' });
          return;
        }
        finish({ hit: true, response: parsed.response ?? null });
      } catch {
        finish({ hit: false, reason: 'invalid_json' });
      }
    });
    sock.on('error', () => {
      clearTimeout(cTimer);
      clearTimeout(rTimer);
      finish({ hit: false, reason: 'socket_error' });
    });
  });
}

async function emitFailClosedIfMutating(event, { eventName, client, reason }) {
  const resolvedEvt = eventName || event?.hook_event_name || event?.hookEventName || event?.event || 'PreToolUse';
  if (resolvedEvt !== 'PreToolUse' || !event) return;
  const isAg = client === 'antigravity' || Boolean(event?.toolCall);
  let isProvablyReadOnly = false;
  try {
    const { classifyDeterministic } = await import('../src/guard.mjs');
    const { loadGuardConfig } = await import('../src/guard-config.mjs');
    const rawTool = String(isAg ? event?.toolCall?.name : event?.tool_name || '');
    const toolIn = (isAg ? event?.toolCall?.args : event?.tool_input) || {};
    const baseName = rawTool.trim().split('__').pop().split('.').pop().toLowerCase();
    const cwd =
      toolIn.workdir ||
      toolIn.cwd ||
      event?.cwd ||
      (Array.isArray(event?.workspacePaths) ? event.workspacePaths[0] : null) ||
      process.cwd();
    const cfg = loadGuardConfig();
    const det = classifyDeterministic({ rawName: rawTool, baseName, input: toolIn, cwd, cfg });
    isProvablyReadOnly =
      det.action === 'allow' &&
      (det.by === 'readonly_tool' ||
        det.by === 'readonly_bash' ||
        det.by === 'counsel_tool' ||
        det.by === 'counsel_appeal_cli');
  } catch {
    isProvablyReadOnly = false;
  }
  if (!isProvablyReadOnly) {
    const denyOut = isAg
      ? { decision: 'deny', reason }
      : {
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: reason,
          },
        };
    process.stdout.write(`${JSON.stringify(denyOut)}\n`);
  }
}

async function main() {
  const { eventName, client, pushGateOnly } = parseFlags(process.argv.slice(2));
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return;

  let event;
  try {
    event = JSON.parse(raw);
  } catch {
    return;
  }

  const cacheDir = process.env.COUNSEL_CACHE_DIR || join(homedir(), '.cache', 'counsel');
  const sockPath = join(cacheDir, 'guard.sock');
  const envOverrides = {};
  for (const k of [
    'COUNSEL_SKIP',
    'COUNSEL_HOOK_DISABLED',
    'COUNSEL_GUARD_OFF',
    'COUNSEL_GUARD_MODE',
    'COUNSEL_GUARD_SCOPE',
    'COUNSEL_GUARD_FAIL_CLOSED',
    'COUNSEL_GUARD_MODEL',
    'COUNSEL_MODEL',
    'COUNSEL_CONFIG_DIR',
    'COUNSEL_CACHE_DIR',
    'JEV_API_URL',
    'TYPESAFE_AI_API_KEY',
    'TYPESAFE_API_KEY',
  ]) {
    if (process.env[k] !== undefined) envOverrides[k] = process.env[k];
  }

  const daemonRes = await tryWarmDaemon(sockPath, { event, eventName, client, pushGateOnly, envOverrides });
  if (daemonRes.hit) {
    if (daemonRes.response) {
      process.stdout.write(`${JSON.stringify(daemonRes.response)}\n`);
    }
    return;
  }
  // Do NOT double-run an in-flight Jev call or ledger mutation if the daemon accepted the request and timed out.
  // For PreToolUse calls that cannot be proved strictly read-only/lock-exempt via canonical classification
  // (including edits/patches under lock, non-empty write_stdin, non-readonly shell, and PR/push actions),
  // fail CLOSED so a busy/timed-out daemon can NEVER silently permit an unverified mutation or publication!
  if (daemonRes.reason === 'response_timeout') {
    await emitFailClosedIfMutating(event, {
      eventName,
      client,
      reason:
        'Counsel Guardrail timed out waiting for daemon verification on a potentially mutating or publication tool call (fail-closed to protect Pre-Push Gate and Accountability Locks). Retry once the daemon is free.',
    });
    return;
  }

  // Fallback: direct lightweight in-process evaluation (fail-closed on unexpected error for mutating PreToolUse calls)
  try {
    const { evaluateHookEvent } = await import('../src/hook.mjs');
    const response = await evaluateHookEvent(event, { eventName, client, pushGateOnly });
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  } catch (err) {
    await emitFailClosedIfMutating(event, {
      eventName,
      client,
      reason: `Counsel Guardrail encountered an internal evaluation error (${String(err?.message || err).slice(0, 140)}) on a potentially mutating or publication tool call (fail-closed). Retry after resolving the error.`,
    });
  }
}

main().catch(() => {
  // Never emit malformed stdout if stdin/init fails before event parsing
});
