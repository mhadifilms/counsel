#!/usr/bin/env node
/**
 * Ultra-fast dedicated hook entrypoint for Counsel v2.1.
 *
 * Avoids loading CLI/MCP/verifier modules on hot hook invocations:
 *   1. Tries warm local Unix-socket daemon (~/.cache/counsel/guard.sock) with 25ms timeout.
 *   2. Falls back to direct lightweight in-process execution if daemon is not running.
 */

import { existsSync } from 'node:fs';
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
  if (!existsSync(sockPath)) return Promise.resolve({ hit: false, reason: 'no_socket' });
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
  // For mandatory publication PreToolUse checks (push / PR creation), fail CLOSED instead of silently allowing!
  if (daemonRes.reason === 'response_timeout') {
    const resolvedEvt = eventName || event?.hook_event_name || event?.hookEventName || event?.event || 'PreToolUse';
    if (resolvedEvt === 'PreToolUse') {
      const isAg = client === 'antigravity' || Boolean(event?.toolCall);
      const rawTool = String(isAg ? event?.toolCall?.name : event?.tool_name || '');
      const toolIn = (isAg ? event?.toolCall?.args : event?.tool_input) || {};
      const wrapperTarget = /(^|[_.])tool_call$/i.test(rawTool) ? String(toolIn.name || '') : '';
      const isPrTool =
        /(^|[_.])(?:pull_request_create|create_pull_request)$/i.test(rawTool) ||
        /(^|[_.])(?:pull_request_create|create_pull_request)$/i.test(wrapperTarget);
      const shellCmd = String(toolIn.command || toolIn.cmd || toolIn.CommandLine || toolIn.chars || toolIn.input || '');
      const mayPublish = pushGateOnly || isPrTool || /\b(?:git\b[^\n]*\bpush\b|gh\b[^\n]*\bpr\s+create\b)/i.test(shellCmd);
      if (mayPublish) {
        const reason =
          'Counsel Pre-Push Gate timed out waiting for daemon verification of a mandatory push/PR publication. Retry the command after verifying Counsel review status (`counsel diff --pre-pr`).';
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
    return;
  }

  // Fallback: direct lightweight in-process evaluation
  const { evaluateHookEvent } = await import('../src/hook.mjs');
  const response = await evaluateHookEvent(event, { eventName, client, pushGateOnly });
  if (response) {
    process.stdout.write(`${JSON.stringify(response)}\n`);
  }
}

main().catch(() => {
  // Hooks fail open on unexpected internal crash so sessions are never bricked
});
