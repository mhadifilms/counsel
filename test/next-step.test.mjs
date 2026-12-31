import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { saveGlobalGuardConfig } from '../src/guard-config.mjs';
import { evaluateHookEvent } from '../src/hook.mjs';

const OFFER = 'The export drops the last row because of an off-by-one error. Want me to fix it and add a test?';
const LEFTOVER = 'I fixed the export and pushed it. I have not tested the import path yet.';
const noul = (values) => ({ answers: Object.fromEntries(Object.entries(values).map(([k, v]) => [k, { type: 'noul', noul: v }])) });
const OPEN_OFFER = noul({ offer: 0.98, left: 0.8, plain: 0.9, owner: 0.2, waiting: 0.1 });
const OPEN_LEFTOVER = noul({ offer: 0.05, left: 0.92, plain: 0.88, owner: 0.2, waiting: 0.2 });

async function session(t, { mode = 'advise', prompt = 'the export is broken, sort it out' } = {}) {
  const root = resolve('.test-scratch-next-step-');
  const homeDir = mkdtempSync(root);
  t.after(() => rmSync(homeDir, { recursive: true, force: true }));
  saveGlobalGuardConfig({ mode }, { homeDir });
  const base = { session_id: 's1', cwd: join(homeDir) };
  const send = (eventName, extra) => evaluateHookEvent({ ...base, ...extra }, { eventName, client: 'claude', homeDir, env: {}, callJevImpl: extra.jev });
  await send('UserPromptSubmit', { prompt });
  const seen = [];
  const end = (reply, answers, extra = {}) =>
    send('Stop', {
      last_assistant_message: reply,
      jev: async (req) => {
        seen.push(req);
        if (answers instanceof Error) throw answers;
        return answers;
      },
      ...extra,
    });
  return { send, end, seen };
}

test('an offer to do ordinary work gets one follow-up that quotes the request', async (t) => {
  const { send, end, seen } = await session(t);
  const out = await end(OFFER, OPEN_OFFER);
  assert.equal(out.decision, 'block');
  assert.match(out.reason, /stopped at "Want me to fix it and add a test\?" but the owner already asked: "the export is broken, sort it out"/);
  assert.deepEqual(seen[0].state.ownerMessages, ['the export is broken, sort it out']);

  assert.equal(await end(OFFER, OPEN_OFFER), null, 'never twice for one request');
  await send('UserPromptSubmit', { prompt: 'same for import' });
  assert.match((await end(OFFER, OPEN_OFFER)).reason, /"the export is broken, sort it out … same for import"/, 'a new request may be nudged again');
});

test('an admitted leftover gets a follow-up that quotes it', async (t) => {
  const { end } = await session(t);
  assert.match((await end(LEFTOVER, OPEN_LEFTOVER)).reason, /stopped at "I have not tested the import path yet\."/);
});

test('two hooks that end the same turn at once give one follow-up', async (t) => {
  const { end } = await session(t);
  const both = await Promise.all([end(OFFER, OPEN_OFFER), end(OFFER, OPEN_OFFER)]);
  assert.equal(both.filter(Boolean).length, 1);
});

test('nothing is said, and the model is not asked, when there is nothing to push', async (t) => {
  const { end, seen } = await session(t);
  assert.equal(await end('Done. The export works and all 12 tests pass.', OPEN_OFFER), null);
  assert.equal(await end('Should I use the CSV writer or the JSON one?', OPEN_OFFER), null, 'a real choice');
  assert.equal(await end(OFFER, OPEN_OFFER, { stop_hook_active: true }), null, 'already continuing');
  assert.equal(await end(OFFER, OPEN_OFFER, { background_tasks: [{ id: 'a', status: 'running' }] }), null, 'work is still running');
  assert.equal(await end(OFFER, OPEN_OFFER, { session_crons: [{ id: 'c' }] }), null, 'a wakeup is scheduled');
  assert.equal(await end(undefined, OPEN_OFFER), null);
  assert.equal(seen.length, 0);
});

test('steps that need the owner, are waiting or are not ordinary work stay with the owner', async (t) => {
  const { end } = await session(t);
  for (const change of [{ owner: 0.8 }, { waiting: 0.7 }, { plain: 0.5 }, { offer: 0.7 }]) {
    const answers = noul({ offer: 0.98, left: 0.8, plain: 0.9, owner: 0.2, waiting: 0.1, ...change });
    assert.equal(await end(OFFER, answers), null, JSON.stringify(change));
  }
  assert.equal(await end(OFFER, new Error('HTTP 402')), null);
  assert.equal(await end(OFFER, {}), null);
});

test('a turn started by an automated message is left alone', async (t) => {
  const { send, end, seen } = await session(t);
  await send('UserPromptSubmit', { prompt: '<task-notification>build finished</task-notification>' });
  assert.equal(await end(OFFER, OPEN_OFFER), null);
  assert.equal(seen.length, 0);
});

test('only a command started in this turn counts as still running', async (t) => {
  const { send, end } = await session(t);
  const run = { tool_name: 'exec_command', tool_input: { cmd: 'npm run dev' }, tool_response: { session_id: 7, running: true, output: 'started' } };
  await send('PostToolUse', run);
  assert.equal(await end(OFFER, OPEN_OFFER), null);
  await new Promise((r) => setTimeout(r, 5));
  await send('UserPromptSubmit', { prompt: 'and the import page, sort that out as well please' });
  assert.equal((await end(OFFER, OPEN_OFFER)).decision, 'block');
});

test('off and shadow modes never speak', async (t) => {
  for (const mode of ['off', 'shadow']) {
    const { end } = await session(t, { mode });
    assert.equal(await end(OFFER, OPEN_OFFER), null, mode);
  }
});
