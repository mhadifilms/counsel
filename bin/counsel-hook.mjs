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
  const out = await answer(raw, event, name, client);
  if (out) process.stdout.write(`${JSON.stringify(out)}\n`);
}

main().catch(() => {}); // When Counsel itself breaks, work goes on. Broken output would confuse the client more than none.
