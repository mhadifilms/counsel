#!/usr/bin/env node
/**
 * One hook event comes in on stdin. The client's answer goes out, or nothing to
 * let the action go ahead.
 */
import * as nodeModule from 'node:module';
import { homedir } from 'node:os';
import { join } from 'node:path';

async function answer(raw, event, name, client) {
  const { canSkip } = await import('../src/quick-filter.mjs');
  if (canSkip(raw, event, name)) return null;
  if (name === 'PreToolUse') return (await import('../src/check.mjs')).checkAction(event, { client });
  if (name === 'Stop') return (await import('../src/next-step.mjs')).suggestNextStep(event);
  const { recordPrompt, recordResult } = await import('../src/session.mjs');
  if (name === 'UserPromptSubmit') recordPrompt(event);
  if (/^PostToolUse(?:Failure)?$/.test(name)) recordResult({ hook_event_name: name, ...event });
  return null;
}

/** When Counsel itself breaks, work goes on. Only a push or a new pull request waits. This needs no other file. */
function afterCrash(event, name, client, err) {
  const call = JSON.stringify(event.toolCall || [event.tool_name, event.tool_input]).replace(/\\[nrt]/g, ' ');
  if (name !== 'PreToolUse' || !/\bgit\b.*\bpush\b|\bgh\b.*\bpr\b.*\b(?:create|new)\b|pull_request_create|create_pull_request/i.test(call)) return null;
  const reason = `Counsel held this back: it broke before it could check whether this commit was reviewed (${String(err?.message || err).slice(0, 200)}). Tell the owner.`;
  if (client === 'antigravity') return { decision: 'deny', reason };
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } };
}

async function main() {
  // Counsel's own reviewers run in the same clients. They are not checked or reminded.
  if (process.env.COUNSEL_REVIEWER) return;
  // Reuse compiled code between hooks. Without a folder Node would use the system temp folder.
  nodeModule.enableCompileCache?.(join(homedir(), '.cache', 'counsel', 'compiled'));
  const flag = (name) => process.argv[process.argv.indexOf(name) + 1 || process.argv.length];
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  let event;
  try {
    event = JSON.parse(raw);
  } catch {
    return;
  }
  const name = flag('--event') || event.hook_event_name;
  const client = event.toolCall ? 'antigravity' : flag('--client') || 'claude';
  let out;
  try {
    out = await answer(raw, event, name, client);
  } catch (err) {
    out = afterCrash(event, name, client, err);
  }
  if (out) process.stdout.write(`${JSON.stringify(out)}\n`);
}

main().catch(() => {}); // Broken output would confuse the client more than none.
