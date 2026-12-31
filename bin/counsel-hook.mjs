#!/usr/bin/env node
/**
 * Hook entrypoint for Counsel. Reads one hook event on stdin and prints the
 * client's decision JSON, or nothing to let the action through.
 */
import * as nodeModule from 'node:module';
import { homedir } from 'node:os';
import { join } from 'node:path';

// Reuse compiled code between hooks. Without a folder Node would use the system temp folder.
nodeModule.enableCompileCache?.(join(homedir(), '.cache', 'counsel', 'compiled'));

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

  const { canSkip } = await import('../src/quick-filter.mjs');
  if (canSkip(raw, event, eventName || event.hook_event_name)) return;

  if ((eventName || event.hook_event_name) === 'Stop' && client !== 'antigravity') {
    const { suggestNextStep } = await import('../src/next-step.mjs');
    const response = await suggestNextStep(event);
    if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
    return;
  }

  // Fail closed on an unexpected error for PreToolUse calls that can change something.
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
