/** The real hook processes, as the clients start them. */
import assert from 'node:assert/strict';
import { cpSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { readSession } from '../src/session.mjs';
import { folder, HOME, makeBranch, opts, run } from './helpers.mjs';

const hook = async (event, name, { bin = resolve('bin'), file = 'counsel-hook.mjs', env = {} } = {}) => {
  const program = file.endsWith('.sh') ? 'sh' : process.execPath;
  const input = typeof event === 'string' ? event : JSON.stringify(event);
  const { status, stdout, stderr } = await run(program, [join(bin, file), '--event', name, '--client', 'claude'], { input, env: { PATH: process.env.PATH, HOME, ...env } });
  assert.deepEqual([status, stderr], [0, '']);
  return stdout ? JSON.parse(stdout) : null;
};
const bash = (command, more = {}) => ({ session_id: 'live', cwd: '/', tool_name: 'Bash', tool_input: { command }, ...more });
const denied = (out) => out?.hookSpecificOutput?.permissionDecision === 'deny';

test('one chat, from the request to the result', async () => {
  const { dir } = makeBranch();
  const here = (command, more) => bash(command, { cwd: dir, ...more });
  assert.equal(await hook({ session_id: 'live', cwd: dir, prompt: 'fix the export of the weekly report please' }, 'UserPromptSubmit'), null);
  for (const file of ['counsel-hook.sh', 'counsel-hook.mjs']) {
    assert.equal(await hook(here('git status'), 'PreToolUse', { file }), null);
    assert.ok(denied(await hook(here('ls; rm -r' + 'f ~/'), 'PreToolUse', { file })));
    assert.ok(denied(await hook(here('git push origin feature'), 'PreToolUse', { file })));
  }
  const after = async (command, stdout, name = 'PostToolUse') => assert.equal(await hook(here(command, { tool_response: { stdout } }), name), null);
  await after('ls -la', 'a\nb');
  await after('tail run.log', '9 skipped');
  await after('gh pr checks 12', 'no checks', 'PostToolUseFailure');
  await after('./check-types', 'ok');
  const session = readSession('live', opts);
  assert.equal(session.sessionGoal, 'fix the export of the weekly report please');
  assert.deepEqual(session.toolEvents.map((e) => [e.target, e.status]), [['tail run.log', 'completed'], ['gh pr checks 12', 'failed'], ['./check-types', 'completed']]);
  assert.equal(await hook({ session_id: 'live', cwd: dir, last_assistant_message: 'Done.' }, 'Stop'), null);
});

test('events Counsel does not know, and damaged ones, pass', async () => {
  for (const [event, name] of [['', 'PreToolUse'], ['{"tool', 'PreToolUse'], ['{}', 'PreToolUse'], ['{}', 'SessionEnd'], ['[]', 'Stop']]) assert.equal(await hook(event, name), null, `${name} ${event}`);
});

test('Counsel\'s own reviewers are not checked', async () => {
  for (const file of ['counsel-hook.sh', 'counsel-hook.mjs']) assert.equal(await hook(bash('git push'), 'PreToolUse', { file, env: { COUNSEL_REVIEWER: '1' } }), null, file);
});

test('when Counsel breaks, work goes on and only publishing waits', async () => {
  const dir = folder('broken');
  for (const part of ['bin', 'src', 'rules']) cpSync(part, join(dir, part), { recursive: true });
  const bin = join(dir, 'bin');
  for (const broken of ['shell.mjs', 'store.mjs', 'quick-filter.mjs']) {
    cpSync('src', join(dir, 'src'), { recursive: true });
    writeFileSync(join(dir, 'src', broken), 'throw new Error("broken file");\n');
    assert.equal(await hook(bash('rm x'), 'PreToolUse', { bin }), null, broken);
    assert.equal(await hook({ session_id: 'x', prompt: 'hello' }, 'UserPromptSubmit', { bin }), null, broken);
    assert.equal(await hook({ session_id: 'x', last_assistant_message: 'Want me to fix it?' }, 'Stop', { bin }), null, broken);
    for (const event of [bash('git push'), bash('cd x\ngit push origin feature'), bash('npm test\ngh pr new --fill'), { tool_name: 'mcp__t3-code__pull_request_create', tool_input: {} }]) {
      const out = await hook(event, 'PreToolUse', { bin });
      assert.ok(denied(out), `${broken} ${JSON.stringify(event)}`);
      assert.match(out.hookSpecificOutput.permissionDecisionReason, /it broke before it could check[\s\S]*Tell the owner/);
    }
    assert.equal((await hook({ toolCall: { name: 'run_command', args: { CommandLine: 'git push' } } }, 'PreToolUse', { bin })).decision, 'deny');
  }
});
