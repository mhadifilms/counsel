import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';
import { changeSession, countTests, ownerText, readSession, recordPrompt, recordResult, sessionFor } from '../src/session.mjs';
import { folder, opts, put } from './helpers.mjs';

const ASK = 'please fix the export of the weekly report';
const prompt = (session_id, text) => recordPrompt({ session_id, prompt: text }, opts);
const events = (id) => readSession(id, opts).toolEvents;

test('only the owner counts as the owner', () => {
  assert.equal(ownerText(ASK), ASK);
  for (const text of [
    '<task-notification>done</task-notification>', 'Tool loaded.', 'Stop hook feedback:\nx', 'Counsel: you stopped at "x"', 'Counsel held back `git push`: x', 'Counsel flagged this (x)', 'Update on pull request #12: checks failed',
    'This session is being continued from a previous conversation that ran out of context.', 'Base directory for this skill: /x', '<hook_prompt hook_run_id="stop:1">go on</hook_prompt>', '', undefined,
  ]) assert.equal(ownerText(text), '', String(text));
  assert.equal(ownerText(`<system-reminder>rules</system-reminder>\n${ASK}`), ASK);
  assert.equal(ownerText(`# AGENTS.md instructions for /x\n<INSTRUCTIONS>rules</INSTRUCTIONS>\n${ASK}`), ASK);
  assert.equal(ownerText('Counsel needs a new name'), 'Counsel needs a new name');
  const quoted = '[assistant-quote-1]\n<assistant_citations>[{"id":"q1","citation":{"text":"I could delete it","comment":"no, keep it"}}]</assistant_citations>';
  assert.equal(ownerText(quoted), '[q1]: no, keep it', 'the quoted reply is not the owner speaking');
});

test('a short follow-up keeps the goal and the failures it is about, a new request does not', () => {
  prompt('goal', ASK);
  recordResult({ session_id: 'goal', tool_name: 'Bash', tool_input: { command: 'npm test' }, tool_response: { stdout: '3 passed, 1 failed' } }, opts);
  prompt('goal', 'continue');
  let now = readSession('goal', opts);
  assert.deepEqual([now.sessionGoal, now.turnId, now.toolEvents.length], [ASK, 2, 1]);
  prompt('goal', 'now write the release notes for the next version');
  now = readSession('goal', opts);
  assert.deepEqual([now.sessionGoal, now.toolEvents.length, now.userMessages.length], ['now write the release notes for the next version', 0, 3]);
});

test('a secret in a long request does not survive the cut', () => {
  const secret = 'API_TOKEN=q7Zp2Lx9Wv4Kd8Rt';
  prompt('cut', `${'x '.repeat(740)}${secret} please use this`);
  assert.doesNotMatch(JSON.stringify(readSession('cut', opts)), /q7Zp/);
});

test('without a prompt event the request comes from the transcript', () => {
  const dir = folder();
  const rows = (...list) => list.map((row) => (typeof row === 'string' ? row : JSON.stringify(row))).join('\n');
  put(dir, {
    'claude.jsonl': rows(
      { message: { role: 'user', content: 'an older one' } }, { message: { role: 'user', content: [{ type: 'text', text: ASK }, { type: 'image' }] } },
      { isMeta: true, message: { role: 'user', content: 'inserted' } }, { isSidechain: true, message: { role: 'user', content: 'to a helper' } }, { message: { role: 'user', content: '<task-notification>x</task-notification>' } },
      { message: { role: 'assistant', content: 'sure' } }, '{"cut off',
    ),
    'codex.jsonl': rows({ type: 'event_msg', payload: { type: 'user_message', message: ASK } }, { payload: { type: 'agent_message', message: 'sure' } }),
  });
  for (const file of ['claude', 'codex']) {
    const event = { session_id: `t-${file}`, transcript_path: join(dir, `${file}.jsonl`) };
    assert.equal(sessionFor(event, opts).sessionGoal, ASK, file);
    assert.equal(sessionFor(event, opts).turnId, 1, 'read once');
  }
  assert.equal(sessionFor({ session_id: 't-none', transcript_path: '/nowhere' }, opts).sessionGoal, '');
});

test('Antigravity sends the request with each action, but a helper has no owner', () => {
  const event = (more) => ({ conversationId: 'agy', toolCall: {}, lastUserInput: `<USER_REQUEST><t3_code_instructions>x</t3_code_instructions><user_request>${ASK}</user_request></USER_REQUEST>`, ...more });
  assert.equal(sessionFor(event(), opts).sessionGoal, ASK);
  assert.equal(sessionFor(event(), opts).turnId, 1);
  assert.equal(sessionFor(event({ conversationId: 'helper', rootConversationId: 'agy' }), opts).sessionGoal, '');
});

test('how a command ended is read from every client', () => {
  const ended = (tool_response, more = {}) => {
    const session_id = `e${Math.random()}`;
    recordResult({ session_id, tool_name: 'Bash', tool_input: { command: 'npm test' }, tool_response, ...more }, opts);
    const { status, exitCode } = events(session_id)[0];
    return [status, exitCode];
  };
  assert.deepEqual(ended({ stdout: 'ok' }), ['completed', null]);
  assert.deepEqual(ended({ stdout: '2 passed, 1 failed' }), ['failed', null]);
  assert.deepEqual(ended({ exit_code: 0, output: 'printed: 1 failed' }), ['completed', 0], 'the exit code decides');
  assert.deepEqual(ended('Process exited with code 1\nOutput:\nx'), ['failed', 1]);
  assert.deepEqual(ended('Process exited with code -9\nOutput:\nx'), ['failed', -9]);
  assert.deepEqual(ended('Process exited with code 0\nOutput:\nexit code 1'), ['completed', 0], 'output is not a header');
  assert.deepEqual(ended('x', { hook_event_name: 'PostToolUseFailure' }), ['failed', null]);
  assert.deepEqual(ended({ status: 'terminated' }), ['failed', null]);
  assert.deepEqual(ended({ session_id: 4, output: 'started' }), ['running', null]);
  assert.deepEqual(ended('Process running with session ID 4\nOutput:\n'), ['running', null]);
});

test('a poll updates the command it asks about', () => {
  const codex = (tool_name, tool_input, tool_response, more) => recordResult({ session_id: 'poll', tool_name, tool_input, tool_response, ...more }, opts);
  codex('exec_command', { cmd: 'npm test' }, 'Process running with session ID 7\nOutput:\n4 passed');
  codex('exec_command', { cmd: 'ls' }, 'Process exited with code 0\nOutput:\n');
  codex('write_stdin', { session_id: 7, chars: '' }, 'connection lost', { is_error: true });
  assert.equal(events('poll').find((e) => e.target === 'npm test').status, 'running', 'a poll that failed says nothing');
  codex('write_stdin', { session_id: 7, chars: '' }, 'Process exited with code 1\nOutput:\n2 failed');
  const last = events('poll').at(-1);
  assert.deepEqual([last.target, last.status, last.exitCode, last.testCounts], ['npm test', 'failed', 1, { passed: 4, failed: 2, skipped: 0 }]);
  codex('write_stdin', { session_id: 7, chars: '' }, 'Process running with session ID 7\nOutput:\n');
  assert.equal(events('poll').at(-1).status, 'failed', 'an old answer does not bring it back');
});

test('a secret is removed before the output is cut', () => {
  recordResult({ session_id: 'cut', tool_name: 'Bash', tool_input: { command: 'x' }, tool_response: `Process exited with code 1\nOutput:\nPASSWORD=${'abcdefgh'.repeat(40)}${'\n12345678'.repeat(30)}` }, opts);
  assert.doesNotMatch(events('cut')[0].outputTail, /abcdefgh/);
});

test('test counts are read from common runners', () => {
  assert.deepEqual(countTests('=== 12 passed, 3 skipped in 2s ==='), { passed: 12, failed: 0, skipped: 3 });
  assert.deepEqual(countTests('# tests 5\n# pass 4\n# fail 1\n# skipped 0'), { passed: 4, failed: 1, skipped: 0 });
  assert.equal(countTests('all fine'), undefined);
});

test('the list of commands stays short, but a running one is never dropped', () => {
  recordResult({ session_id: 'many', tool_name: 'exec_command', tool_input: { cmd: 'npm start' }, tool_response: { session_id: 1, running: true } }, opts);
  for (let i = 0; i < 60; i += 1) changeSession('many', (s) => ({ ...s, toolEvents: [...s.toolEvents, { target: `c${i}`, status: 'completed' }] }), opts);
  const targets = events('many').map((e) => e.target);
  assert.deepEqual([targets.length, targets[0], targets.at(-1)], [41, 'npm start', 'c59']);
});
