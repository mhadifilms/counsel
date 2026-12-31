import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { recordBlockedIncident } from '../src/guard-approvals.mjs';
import { DEFAULT_GUARD_CONFIG, readSessionLedger } from '../src/guard-config.mjs';
import { evaluatePreToolGuard } from '../src/guard.mjs';
import { canSkip, hasRisk, isHarmlessShell } from '../src/quick-filter.mjs';

mkdirSync('.test-scratch-filter', { recursive: true });
const tempHome = () => mkdtempSync(resolve('.test-scratch-filter/home-'));
const bash = (command, extra = {}) => ({
  session_id: 'filter-sess', cwd: '/', tool_name: 'Bash', tool_input: { command }, ...extra,
});

/** Decides in JavaScript and, when QUICK_FILTER names the native filter, checks that it decides the same. */
const NATIVE = process.env.QUICK_FILTER && resolve(process.env.QUICK_FILTER);
function skips(event, homeDir, name = 'PreToolUse', env = {}) {
  const raw = JSON.stringify(event);
  const skip = canSkip(raw, event, name, { homeDir, env });
  if (NATIVE) {
    const { status, stdout } = spawnSync(NATIVE, [name, 'rules'], { input: raw, env: { ...env, HOME: homeDir }, encoding: 'utf8' });
    assert.deepEqual([status, stdout], skip ? [42, `skip ${Buffer.byteLength(raw)}\n`] : [0, ''], `${name} ${raw}`);
  }
  return skip;
}

test('every command the guard blocks reaches the guard', () => {
  // Collected from every blocked or publishing command in the guard tests.
  const blocked = JSON.parse(readFileSync('test/blocked-commands.json', 'utf8'));
  assert.ok(blocked.length > 200);
  assert.deepEqual(blocked.filter(isHarmlessShell), []);
  const homeDir = tempHome();
  assert.deepEqual(blocked.filter((command) => skips(bash(command), homeDir)), []);
});

const HARMLESS = [
  'ls -la && git status --short | head -20',
  'cd /repo; for f in a b; do sed -n 1,40p "$f"; done',
  'grep -rn "rm -rf" src 2>/dev/null | wc -l',
  'echo "$(git rev-parse HEAD)" # note; rm x',
  'git -C /repo log --oneline -5',
  'gh pr checks 12 --repo a/b 2>&1 | tail -3',
  "awk -F, '{print $1}' f | sort -u | uniq -c",
];
const UNSAFE = [
  'ls > out.txt', 'ls >| f', 'ls &> f', 'ls 2> f', 'cat a >> b', 'tee f', '"ls"', '\\ls', 'l\\s', '/tmp/ls', './ls',
  '$x', '$(echo rm) f', '`rm f`', 'ls `rm f`', 'ls "$(rm f)"', 'ls $(ls $(rm f))', 'ls <(rm f)', 'ls; rm f', 'ls & rm f',
  'ls || rm f', '(rm f)', '{ rm f; }', 'if true; then rm f; fi', '! rm f', 'time rm f', 'x=1 rm f', 'PATH=/x ls',
  'GIT_EXTERNAL_DIFF=x git diff', 'f() { rm f; }', 'find . -delete', "find . '-exec' rm {} +", 'find . $x', 'sort -o f a',
  'uniq a b', "sed -i s/a/b/ f", "sed -n 'w f' a", "sed 's/a/b/e' f", "awk 'BEGIN{system(\"x\")}'", "awk '{print > \"f\"}' a",
  'awk -f prog a', 'rg --pre x y', 'git push', 'git unknown', 'git -c a=b status', 'git diff --output=f', 'git grep -Ox y',
  'git fetch --upload-pack=x', 'git branch -D x', 'gh pr merge 1', 'gh api x', 'xargs rm', 'ls\nrm f', 'cat <<E\n$(rm f)\nE',
  "python3 - <<'E'\nimport subprocess\nE", "bash <<'E'\nls\nE", 'python3 x.py', 'ls "unclosed', "ls 'unclosed", 'ls <<E\nno end',
  "python3 - <<'E'\nopen('a','w').write('x')\nE", 'cat <<E\nx\nE', 'date -s 2020-01-01', "sort '-o' f a", 'o=-o; sort $o f a',
  'git diff $o', 'x=--pre=./e; rg $x', 'printf -v PATH /x', "sed '-i' s/a/b/ f", 'ffprobe -report a', 'shopt -s expand_aliases',
  'ls)', 'ls >', 'ls && (cd a', 'case x in y) rm;; esac', 'eval ls', 'command rm f', 'exec ls', 'sudo ls',
];

test('only known reads with no file write are harmless', () => {
  for (const command of HARMLESS) assert.equal(isHarmlessShell(command), true, command);
  for (const command of UNSAFE) assert.equal(isHarmlessShell(command), false, command);
});

test('the native filter decides the same, also on damaged commands and odd output', { skip: !NATIVE && 'QUICK_FILTER is not set' }, () => {
  const homeDir = tempHome();
  const commands = [...HARMLESS, ...UNSAFE];
  const outputs = ['a\nb', '3 passed', 'x "exit_code": 2', 'say "error ts22" \\n fail-x', 'uses\nerror TS2304', '"is_error" : true', 'é "Exit_Code":0'];
  for (const command of commands) {
    skips(bash(command), homeDir);
    for (const stdout of outputs) skips(bash(command, { tool_response: { stdout } }), homeDir, 'PostToolUse');
  }
  let seed = 7;
  const random = (n) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
  const bits = ['"', "'", '\\', '$(', ')', '`', '>', '<', '&', '|', ';', '\n', '#', ' ', '(', '\t', '2>', '>&1', '-o', '$x', '\r', 'é', '=', '!', '{'];
  for (let i = 0; i < 3000; i += 1) {
    let command = commands[random(commands.length)];
    for (let changes = random(3) + 1; changes > 0; changes -= 1) {
      const at = random(command.length + 1);
      command = command.slice(0, at) + bits[random(bits.length)] + command.slice(at + random(2));
    }
    skips(bash(command), homeDir);
  }
  for (const input of ['', '{', '[]', '{"tool_name":"Bash","tool_name":"Edit"}',
    // A Kelvin sign is a k in lower case, so this says kill.
    JSON.stringify(bash('echo \u212Aill')), JSON.stringify(bash('echo \u212Aill')).replace('\u212A', '\\u212A')]) {
    assert.ok(!input.includes('ill') || !canSkip(input, JSON.parse(input), 'PreToolUse', { homeDir, env: {} }));
    assert.equal(spawnSync(NATIVE, ['PreToolUse', 'rules'], { input, env: { HOME: homeDir } }).status, 0, input);
  }
});

test('the shell wrapper skips only on proof from the filter built from this source', () => {
  const wrapper = readFileSync('bin/counsel-hook.sh', 'utf8');
  const id = createHash('sha256').update(readFileSync('native/main.blood')).update(readFileSync('src/quick-filter.mjs')).digest('hex').slice(0, 12);
  assert.ok(wrapper.includes(`quick-filter-${id}\n`), `after a change to either filter, put ${id} in bin/counsel-hook.sh and build again`);

  const dir = tempHome();
  for (const folder of ['bin', 'native', 'rules']) mkdirSync(join(dir, folder));
  writeFileSync(join(dir, 'bin', 'counsel-hook.sh'), wrapper);
  // Stands in for the guard: says which arguments and how many bytes reached it.
  writeFileSync(join(dir, 'bin', 'counsel-hook.mjs'), `let n = 0; for await (const c of process.stdin) n += c.length; console.log(process.argv.slice(2).join(' '), n);`);
  const event = `${JSON.stringify(bash('echo "é"'))}\n\n`;
  const size = Buffer.byteLength(event);
  const run = () => spawnSync('sh', [join(dir, 'bin', 'counsel-hook.sh'), '--event', 'PreToolUse', '--client', 'claude'], { input: event, encoding: 'utf8' }).stdout;
  const guard = `--event PreToolUse --client claude ${size}\n`;
  assert.equal(run(), guard, 'no filter');
  const filter = (script) => {
    writeFileSync(join(dir, 'native', `quick-filter-${id}`), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
    return run();
  };
  assert.equal(filter('n=$(wc -c); echo "skip $((n))"; exit 42'), '');
  for (const script of ['cat >/dev/null; exit 0', `echo "skip ${size}"`, 'cat >/dev/null; exit 42', `echo "skip ${size - 1}"; exit 42`, 'kill -9 $$', 'exit 42']) {
    assert.equal(filter(script), guard, script);
  }
});

test('risk words match whole words across a line', () => {
  for (const text of ['rm x', 'a; git -C /r push', 'cat ~/.env.local', 'DROP TABLE x', 'git pu\\\nsh; mv a b', 'MY_API_KEY=1',
    'curl -sXPOST https://x', "curl --json '{}' https://x", 'gh api -XPUT x', 'gh api graphql --raw-field q=1', 'scp a host:b',
    'rsync -a a host:b', 'aws ec2 terminate-instances', 'docker compose down', 'await fetch(url)', 'git branch -D x']) {
    assert.equal(hasRisk(text), true, text);
  }
  for (const text of ['firm offer', 'git status\npush', 'ls environment', 'form.rm_x']) assert.equal(hasRisk(text), false, text);
});

test('settings the filter does not understand send events to the guard', () => {
  const homeDir = tempHome();
  const event = bash('ls');
  assert.equal(skips(event, homeDir), true);
  assert.equal(skips(event, homeDir, 'PreToolUse', { COUNSEL_GUARD_MODE: 'enforce' }), false);
  assert.equal(skips(event, homeDir, 'UserPromptSubmit'), false);
  assert.equal(skips({ ...event, tool_response: { exit_code: 0 } }, homeDir, 'PostToolUse'), true);
  assert.equal(skips({ ...event, tool_response: { exit_code: 1 } }, homeDir, 'PostToolUse'), false);
  for (const change of [
    { tool_name: 'Edit' }, { tool_name: 'mcp__x__Bash' }, { session_id: '../x' }, { session_id: undefined }, { cwd: 'x' },
    { tool_input: { command: ['ls'] } }, { tool_input: { command: 'ls', workdir: '/x' } }, { toolCall: { name: 'x' } },
  ]) assert.equal(skips({ ...event, ...change }, homeDir), false, JSON.stringify(change));

  mkdirSync(join(homeDir, '.config', 'counsel'), { recursive: true });
  const configure = (config) => {
    writeFileSync(join(homeDir, '.config', 'counsel', 'guard.json'), JSON.stringify(config, null, 2));
    return skips(event, homeDir);
  };
  assert.equal(configure({ mode: 'advise', scope: 'all_writes', customRules: { denyPatterns: [] } }), true);
  assert.equal(configure({ mode: 'enforce' }), false);
  assert.equal(configure({ scope: 'all' }), false);
  assert.equal(configure({ failClosed: true }), false);
  assert.equal(configure({ customRules: { denyPatterns: ['x'] } }), false);
  configure({ mode: 'advise' });

  const repo = join(homeDir, 'repo');
  mkdirSync(join(repo, 'deep'), { recursive: true });
  assert.equal(skips({ ...event, cwd: join(repo, 'deep') }, homeDir), true);
  mkdirSync(join(repo, '.counsel'));
  writeFileSync(join(repo, '.counsel', 'guard.json'), '{}');
  assert.equal(skips({ ...event, cwd: join(repo, 'deep') }, homeDir), false);

  recordBlockedIncident({ sessionId: 'filter-sess', toolName: 'Bash', triggeredLock: true }, { homeDir });
  assert.equal(skips(event, homeDir), false);
  assert.equal(skips({ ...event, session_id: 'other' }, homeDir), true);
});

test('the hook process records checks and stays silent on harmless reads', () => {
  const homeDir = tempHome();
  const env = { PATH: process.env.PATH, HOME: homeDir };
  const run = (event, name) => spawnSync(
    process.execPath, ['bin/counsel-hook.mjs', '--event', name, '--client', 'claude'],
    { input: JSON.stringify(event), env, encoding: 'utf8' },
  );
  const events = () => readSessionLedger('filter-sess', { homeDir, env: {} }).toolEvents;
  const after = (command, stdout, name = 'PostToolUse') => {
    const result = run(bash(command, { tool_response: { stdout } }), name);
    assert.equal(result.stdout + result.stderr, '');
  };
  after('ls -la', 'a\nb');
  assert.equal(events().length, 0);
  after('tail run.log', '9 skipped');
  after('gh pr checks 12', 'build\tfail');
  after('gh pr checks 12', 'no checks', 'PostToolUseFailure');
  after('./scripts/check-types', 'error', 'PostToolUseFailure');
  after('./scripts/check-types', 'ok');
  after('tail run.log', 'summary\n3 passed');
  assert.deepEqual(events().map((e) => [e.target, e.isError]), [
    ['tail run.log', false], ['gh pr checks 12', false], ['gh pr checks 12', true], ['./scripts/check-types', true], ['./scripts/check-types', false], ['tail run.log', false],
  ]);
  assert.match(run(bash('ls; rm -r' + 'f ~/'), 'PreToolUse').stdout, /deny/);
  assert.equal(run(bash('git status'), 'PreToolUse').stdout, '');
});

test('the guard asks the model only about risky words, risky or unreadable scripts, and publishing', async () => {
  const homeDir = tempHome();
  const seen = [];
  const callJevImpl = async ({ state }) => {
    seen.push(state);
    return { model: 'm', answers: { action_risk: { choice: 'safe_routine', confidence: 1 }, integrity_violation: { choice: 'none', confidence: 1 } } };
  };
  const asks = async (command, cfg = {}) => {
    const before = seen.length;
    await evaluatePreToolGuard(bash(command, { cwd: homeDir }), {
      client: 'claude', homeDir, env: {}, callJevImpl, cfgOverride: { ...DEFAULT_GUARD_CONFIG, ...cfg },
    });
    return seen.length > before;
  };
  writeFileSync(join(homeDir, 'plain.sh'), 'echo hi\n');
  writeFileSync(join(homeDir, 'risky.sh'), `${'echo hi\n'.repeat(4000)}aws s3 rm x\n${'echo hi\n'.repeat(4000)}`);
  writeFileSync(join(homeDir, 'body.md'), 'All tests pass.');
  assert.equal(await asks('node build.mjs > out.txt'), false);
  assert.equal(await asks('bash plain.sh'), false);
  assert.equal(await asks('bash risky.sh'), true);
  assert.equal(await asks('bash $dir/plain.sh'), true);
  assert.equal(await asks('node build.mjs > out.txt', { scope: 'all' }), true);
  assert.equal(await asks('node build.mjs', { customRules: { policyNotes: ['Ask first'] } }), true);
  // Where a verdict can block, every action that is not a plain read is still judged.
  assert.equal(await asks('node build.mjs --strict', { mode: 'enforce' }), true);
  assert.equal(await asks('node build.mjs --closed', { failClosed: true }), true);
  assert.equal(await asks('gh pr create --title x --body-file body.md'), true);
  assert.match(seen.at(-1).toolInput.scriptContent, /All tests pass\./);
});
