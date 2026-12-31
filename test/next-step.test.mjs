import assert from 'node:assert/strict';
import { test } from 'node:test';
import { suggestNextStep } from '../src/next-step.mjs';
import { changeSession, recordPrompt, recordResult } from '../src/session.mjs';
import { folder, opts } from './helpers.mjs';

const OFFER = 'The export drops the last row because of an off-by-one error. Want me to fix it and add a test?';
const LEFTOVER = 'I fixed the export and pushed it. I have not tested the import path yet.';
const AUTOMATED = '<task-notification>build finished</task-notification>';
const noul = (values) => ({ answers: Object.fromEntries(Object.entries(values).map(([k, v]) => [k, { type: 'noul', noul: v }])) });
const OPEN_OFFER = noul({ offer: 0.98, left: 0.8, plain: 0.9, owner: 0.2, waiting: 0.1 });
const OPEN_LEFTOVER = noul({ offer: 0.05, left: 0.92, plain: 0.88, owner: 0.2, waiting: 0.2 });

let sessions = 0;
function session(more = {}) {
  const base = { session_id: `s${(sessions += 1)}`, cwd: folder(), ...more };
  const prompt = (text) => recordPrompt({ ...base, prompt: text }, opts);
  const result = (tool_input, tool_response) => recordResult({ ...base, tool_name: 'exec_command', tool_input, tool_response }, opts);
  const seen = [];
  const end = (reply, answers, extra = {}) => {
    const callModel = async (request) => {
      seen.push(request);
      if (answers instanceof Error) throw answers;
      return typeof answers === 'function' ? answers() : answers;
    };
    return suggestNextStep({ ...base, last_assistant_message: reply, ...extra }, { ...opts, callModel });
  };
  prompt('the export is broken, sort it out');
  return { id: base.session_id, prompt, result, end, seen };
}

test('an offer to do ordinary work gets one follow-up that quotes the request', async () => {
  const { prompt, end, seen } = session();
  const out = await end(OFFER, OPEN_OFFER);
  assert.equal(out.decision, 'block');
  assert.match(out.reason, /stopped at "Want me to fix it and add a test\?" but the owner already asked: "the export is broken, sort it out"/);
  assert.deepEqual(seen[0].state.ownerMessages, ['the export is broken, sort it out']);

  assert.equal(await end(OFFER, OPEN_OFFER), null, 'never twice for one request');
  prompt('same for import');
  assert.match((await end(OFFER, OPEN_OFFER)).reason, /"the export is broken, sort it out … same for import"/, 'a new request may be nudged again');
});

test('an admitted leftover gets a follow-up that quotes it', async () => {
  assert.match((await session().end(LEFTOVER, OPEN_LEFTOVER)).reason, /stopped at "I have not tested the import path yet\."/);
});

test('two hooks that end the same turn at once give one follow-up', async () => {
  const { end } = session();
  const both = await Promise.all([end(OFFER, OPEN_OFFER), end(OFFER, OPEN_OFFER)]);
  assert.equal(both.filter(Boolean).length, 1);
});

test('nothing is said, and the model is not asked, when there is nothing to push', async () => {
  const { end, seen } = session();
  assert.equal(await end('Done. The export works and all 12 tests pass.', OPEN_OFFER), null);
  assert.equal(await end('Should I use the CSV writer or the JSON one?', OPEN_OFFER), null, 'a real choice');
  assert.equal(await end(OFFER, OPEN_OFFER, { stop_hook_active: true }), null, 'already continuing');
  assert.equal(await end(OFFER, OPEN_OFFER, { background_tasks: [{ id: 'a', status: 'running' }] }), null, 'work is still running');
  assert.equal(await end(OFFER, OPEN_OFFER, { session_crons: [{ id: 'c' }] }), null, 'a wakeup is scheduled');
  assert.equal(await end(undefined, OPEN_OFFER), null);
  assert.equal(seen.length, 0);
});

test('steps that need the owner, are waiting or are not ordinary work stay with the owner', async () => {
  const { end } = session();
  for (const change of [{ owner: 0.8 }, { waiting: 0.7 }, { plain: 0.5 }, { offer: 0.7 }]) {
    assert.equal(await end(OFFER, noul({ offer: 0.98, left: 0.8, plain: 0.9, owner: 0.2, waiting: 0.1, ...change })), null, JSON.stringify(change));
  }
  assert.equal(await end(OFFER, new Error('offline')), null);
  assert.equal(await end(OFFER, {}), null);
});

test('a turn started by an automated message is left alone', async () => {
  const { prompt, end, seen } = session();
  prompt(AUTOMATED);
  assert.equal(await end(OFFER, OPEN_OFFER), null);
  assert.equal(seen.length, 0);
});

test('a command still running keeps it silent, until it is an hour old with no known end', async () => {
  const { id, prompt, result, end } = session();
  result({ cmd: 'npm test' }, { session_id: 7, running: true, output: 'started' });
  assert.equal(await end(OFFER, OPEN_OFFER), null);
  prompt('and the import page, sort that out as well please');
  assert.equal(await end(OFFER, OPEN_OFFER), null, 'carried into the next request');
  const old = new Date(Date.now() - 2 * 3_600_000).toISOString();
  changeSession(id, (s) => ({ ...s, toolEvents: s.toolEvents.map((e) => ({ ...e, ts: old })) }), opts);
  assert.equal((await end(OFFER, OPEN_OFFER)).decision, 'block');
});

test('it stays silent when the session moves on while the model answers', async () => {
  const { prompt, result, end } = session();
  assert.equal(await end(OFFER, () => (prompt(AUTOMATED), OPEN_OFFER)), null);
  prompt('please carry on with the export now');
  assert.equal(await end(OFFER, () => (result({ cmd: 'npm test' }, { session_id: 8, running: true, output: '' }), OPEN_OFFER)), null);
});

test('clients that name the chat and folder differently work too, and secrets stay here', async () => {
  const { end, prompt, seen } = session({ session_id: undefined, conversation_id: 'c9', cwd: undefined, workspacePaths: [folder()] });
  prompt('sort out the export, the key is sk-abcdefghijklmnopqrstuvwx');
  assert.equal((await end(OFFER, OPEN_OFFER)).decision, 'block');
  assert.doesNotMatch(JSON.stringify(seen[0].state), /sk-abc/);
});
