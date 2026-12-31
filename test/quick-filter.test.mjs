import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { canSkip, hasRisk, isHarmlessShell } from '../src/quick-filter.mjs';

const bash = (command, extra = {}) => ({
  session_id: 'filter-sess', cwd: '/', tool_name: 'Bash', tool_input: { command }, ...extra,
});

/** Decides in JavaScript and, when QUICK_FILTER names the native filter, checks that it decides the same. */
const NATIVE = process.env.QUICK_FILTER && resolve(process.env.QUICK_FILTER);
function skips(event, name = 'PreToolUse') {
  const raw = JSON.stringify(event);
  const skip = canSkip(raw, event, name);
  if (NATIVE) {
    const { status, stdout } = spawnSync(NATIVE, [name, 'rules'], { input: raw, encoding: 'utf8' });
    assert.deepEqual([status, stdout], skip ? [42, `skip ${Buffer.byteLength(raw)}\n`] : [0, ''], `${name} ${raw}`);
  }
  return skip;
}

test('every command that was ever stopped or published something reaches the check', () => {
  const blocked = JSON.parse(readFileSync('test/blocked-commands.json', 'utf8'));
  assert.ok(blocked.length > 200);
  assert.deepEqual(blocked.filter(isHarmlessShell), []);
  assert.deepEqual(blocked.filter((command) => skips(bash(command))), []);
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
  const commands = [...HARMLESS, ...UNSAFE];
  const outputs = ['a\nb', '3 passed', 'x "exit_code": 2', 'say "error ts22" \\n fail-x', 'uses\nerror TS2304', '"is_error" : true', 'é "Exit_Code":0'];
  for (const command of commands) {
    skips(bash(command));
    for (const stdout of outputs) skips(bash(command, { tool_response: { stdout } }), 'PostToolUse');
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
    skips(bash(command));
  }
  for (const input of ['', '{', '[]', '{"tool_name":"Bash","tool_name":"Edit"}',
    // A Kelvin sign is a k in lower case, so this says kill.
    JSON.stringify(bash('echo \u212Aill')), JSON.stringify(bash('echo \u212Aill')).replace('\u212A', '\\u212A')]) {
    assert.ok(!input.includes('ill') || !canSkip(input, JSON.parse(input), 'PreToolUse'));
    assert.equal(spawnSync(NATIVE, ['PreToolUse', 'rules'], { input }).status, 0, input);
  }
});

test('the shell wrapper skips only on proof from the filter built from this source', (t) => {
  const wrapper = readFileSync('bin/counsel-hook.sh', 'utf8');
  const id = createHash('sha256').update(readFileSync('native/main.blood')).update(readFileSync('src/quick-filter.mjs')).digest('hex').slice(0, 12);
  assert.ok(wrapper.includes(`quick-filter-${id}\n`), `after a change to either filter, put ${id} in bin/counsel-hook.sh and build again`);

  const dir = mkdtempSync(resolve('.test-scratch-filter-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const folder of ['bin', 'native', 'rules']) mkdirSync(join(dir, folder));
  writeFileSync(join(dir, 'bin', 'counsel-hook.sh'), wrapper);
  // Stands in for the check: says which arguments and how many bytes reached it.
  writeFileSync(join(dir, 'bin', 'counsel-hook.mjs'), `let n = 0; for await (const c of process.stdin) n += c.length; console.log(process.argv.slice(2).join(' '), n);`);
  const event = `${JSON.stringify(bash('echo "é"'))}\n\n`;
  const size = Buffer.byteLength(event);
  const run = () => spawnSync('sh', [join(dir, 'bin', 'counsel-hook.sh'), '--event', 'PreToolUse', '--client', 'claude'], { input: event, encoding: 'utf8' }).stdout;
  const checked = `--event PreToolUse --client claude ${size}\n`;
  assert.equal(run(), checked, 'no filter');
  const filter = (script) => {
    writeFileSync(join(dir, 'native', `quick-filter-${id}`), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
    return run();
  };
  assert.equal(filter('n=$(wc -c); echo "skip $((n))"; exit 42'), '');
  for (const script of ['cat >/dev/null; exit 0', `echo "skip ${size}"`, 'cat >/dev/null; exit 42', `echo "skip ${size - 1}"; exit 42`, 'kill -9 $$', 'exit 42']) {
    assert.equal(filter(script), checked, script);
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

test('only a finished or planned Claude shell command is skipped', () => {
  const event = bash('ls');
  assert.equal(skips(event), true);
  for (const name of ['UserPromptSubmit', 'PostToolUseFailure', 'Stop']) assert.equal(skips(event, name), false, name);
  assert.equal(skips({ ...event, tool_response: { exit_code: 0 } }, 'PostToolUse'), true);
  assert.equal(skips({ ...event, tool_response: { exit_code: 1 } }, 'PostToolUse'), false);
  for (const change of [
    { tool_name: 'Edit' }, { tool_name: 'mcp__x__Bash' }, { tool_input: { command: ['ls'] } }, { tool_input: { command: 'ls', workdir: '/x' } }, { tool_input: {} }, { toolCall: { name: 'x' } },
  ]) assert.equal(skips({ ...event, ...change }), false, JSON.stringify(change));
});
