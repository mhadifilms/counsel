import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, readFileSync, readlinkSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { install, uninstall } from '../src/install.mjs';
import { folder, put, run } from './helpers.mjs';

const AGY = '.t3/userdata/providers/antigravity/one/config';
const OTHER = { type: 'command', command: 'python3 slack.py' };
const text = (value) => JSON.stringify(value);

/** A home folder of someone who uses all three clients and has hooks and rules of their own. */
function makeHome(files = {}) {
  const homeDir = folder('home');
  put(homeDir, {
    '.codex/hooks.json': text({ hooks: { PreToolUse: [{ matcher: 'slack', hooks: [OTHER] }] } }), '.codex/AGENTS.md': '# My rules\n', '.codex-accounts/work/auth.json': '{}',
    '.claude/settings.json': text({ model: 'x', hooks: { Stop: [{ hooks: [OTHER] }] } }), '.claude/CLAUDE.md': '# Mine\n\nKeep this.\n', '.claude-t3/second/settings.json': '{}',
    '.gemini/config/hooks.json': '{}', [`${AGY}/hooks.json`]: text({ mine: { enabled: true, PreToolUse: [] } }), ...files,
  });
  const read = (file) => readFileSync(join(homeDir, file), 'utf8');
  return { homeDir, read, json: (file) => JSON.parse(read(file)) };
}

test('install turns every client on, once, next to what is already there', () => {
  const { homeDir, read, json } = makeHome();
  const first = install({ homeDir, bin: '/c/bin', env: {} });
  const before = ['.codex/hooks.json', '.claude/settings.json', '.codex/AGENTS.md', `${AGY}/hooks.json`].map(read);
  assert.deepEqual([first.problems, first.notices.length, first.removed], [[], 1, []]);
  assert.match(first.notices[0], /live checks are off until there is a TypeSafe key/);
  assert.deepEqual(install({ homeDir, bin: '/c/bin' }).installed, first.installed);
  assert.deepEqual(['.codex/hooks.json', '.claude/settings.json', '.codex/AGENTS.md', `${AGY}/hooks.json`].map(read), before, 'a second run changes nothing');

  const codex = json('.codex/hooks.json').hooks;
  assert.deepEqual(Object.keys(codex).sort(), ['PostToolUse', 'PreToolUse', 'Stop', 'UserPromptSubmit']);
  assert.deepEqual(codex.PreToolUse[0], { matcher: 'slack', hooks: [OTHER] });
  assert.equal(codex.PreToolUse.length, 2);
  assert.equal(readlinkSync(join(homeDir, '.codex-accounts/work/hooks.json')), join(homeDir, '.codex/hooks.json'));

  const claude = json('.claude/settings.json');
  assert.equal(claude.model, 'x');
  assert.deepEqual(Object.keys(claude.hooks).sort(), ['PostToolUse', 'PostToolUseFailure', 'PreToolUse', 'Stop', 'UserPromptSubmit']);
  assert.equal(claude.hooks.PreToolUse[0].hooks[0].command, 'sh "/c/bin/counsel-hook.sh" --event PreToolUse --client claude');
  assert.equal(claude.hooks.Stop.length, 2);
  assert.ok(json('.claude-t3/second/settings.json').hooks.Stop);
  assert.deepEqual(Object.keys(json(`${AGY}/hooks.json`)), ['mine', 'counsel-pre-push']);
  assert.match(read('.claude/CLAUDE.md'), /^# Mine\n\nKeep this\.\n\n<!-- counsel:start -->\n## Counsel/);
  assert.equal(read('.codex/AGENTS.md').split('<!-- counsel:start -->').length, 2);
});

test('the hook matchers cover the tools of each client', () => {
  const { homeDir, json } = makeHome();
  install({ homeDir });
  const matches = (file, event, tool) => json(file).hooks[event].some((e) => e.hooks[0].command.includes('counsel-hook') && new RegExp(`^(?:${e.matcher})$`).test(tool));
  for (const tool of ['exec_command', 'write_stdin', 'apply_patch', 'functions.exec_command', 'mcp__github__create_pull_request', 'codex_apps.github_create_pull_request', 'mcp__t3-code__tool_call']) assert.ok(matches('.codex/hooks.json', 'PreToolUse', tool), tool);
  for (const tool of ['Bash', 'Edit', 'Write', 'NotebookEdit', 'mcp__x__y']) assert.ok(matches('.claude/settings.json', 'PreToolUse', tool), tool);
  assert.ok(!matches('.claude/settings.json', 'PreToolUse', 'Read'));
});

test('uninstall leaves exactly what the owner had', () => {
  const { homeDir, read, json } = makeHome();
  const files = ['.codex/hooks.json', '.claude/settings.json', '.claude-t3/second/settings.json', '.gemini/config/hooks.json', `${AGY}/hooks.json`];
  const before = files.map(json);
  install({ homeDir });
  assert.deepEqual(uninstall({ homeDir }).problems, []);
  assert.deepEqual(files.map(json), before);
  assert.deepEqual([read('.codex/AGENTS.md'), read('.claude/CLAUDE.md')], ['# My rules\n', '# Mine\n\nKeep this.\n']);
  assert.doesNotMatch(files.map(read).join(), /counsel/);
});

test('an older version is replaced, with its approve command and its settings', () => {
  const old = (event, file = 'counsel-hook.mjs') => ({ type: 'command', command: `node "/old/bin/${file}" --event ${event} --client claude` });
  const approve = '<!-- counsel:approve -->\n# `/approve`';
  const { homeDir, read, json } = makeHome({
    '.claude/settings.json': text({
      hooks: {
        PreToolUse: [{ matcher: 'Bash', hooks: [old('PreToolUse'), OTHER] }, { hooks: [{ type: 'command', command: 'node "/old/bin/counsel.mjs" hook' }] }],
        SubagentStop: [{ hooks: [old('SubagentStop')] }], Stop: [{ hooks: [{ type: 'command', command: 'sh "/old/bin/counsel-hook.sh" --event Stop' }] }],
      },
    }),
    '.claude/CLAUDE.md': 'Top\n\n<!-- counsel:start -->\nold rule\n<!-- counsel:end -->\n\nBottom\n',
    '.claude/commands/approve.md': approve, '.claude-t3/second/commands/approve.md': '# My own approve command',
    '.agents/skills/approve/SKILL.md': approve, '.config/counsel/guard.json': text({ mode: 'advise', customRules: { denyPatterns: ['prod'], policyNotes: [] } }),
  });
  mkdirSync(join(homeDir, '.claude/skills'));
  symlinkSync(join(homeDir, '.agents/skills/approve'), join(homeDir, '.claude/skills/approve'));

  const { removed, notices, problems } = install({ homeDir, env: { TYPESAFE_AI_API_KEY: 'k' } });
  assert.deepEqual(problems, []);
  assert.deepEqual([removed.length, notices.length], [3, 1]);
  assert.match(notices[0], /guard\.json has no effect any more[\s\S]*no longer apply: denyPatterns\./);
  assert.ok(existsSync(join(homeDir, '.config/counsel/guard.json')), 'the owner deletes it');
  assert.ok(!existsSync(join(homeDir, '.claude/commands/approve.md')) && !existsSync(join(homeDir, '.agents/skills/approve')));
  assert.equal(lstatSync(join(homeDir, '.claude/skills/approve'), { throwIfNoEntry: false }), undefined);
  assert.equal(read('.claude-t3/second/commands/approve.md'), '# My own approve command');

  const { hooks } = json('.claude/settings.json');
  assert.doesNotMatch(JSON.stringify(hooks), /\/old\//);
  assert.deepEqual(hooks.PreToolUse[0], { matcher: 'Bash', hooks: [OTHER] });
  assert.equal(hooks.SubagentStop, undefined);
  assert.match(read('.claude/CLAUDE.md'), /^Top\n\n<!-- counsel:start -->\n## Counsel[\s\S]*<!-- counsel:end -->\n\nBottom\n$/);

  uninstall({ homeDir });
  assert.deepEqual(json('.claude/settings.json').hooks, { PreToolUse: [{ matcher: 'Bash', hooks: [OTHER] }] });
  assert.equal(read('.claude/CLAUDE.md'), 'Top\n\nBottom\n');
});

test('a settings file that cannot be read is left alone, and the rest still works', async () => {
  const { homeDir, read, json } = makeHome({ '.claude/settings.json': '{ "model": ' });
  const { problems } = install({ homeDir });
  assert.match(problems.join(), /\.claude\/settings\.json is not valid JSON/);
  assert.equal((await run(process.execPath, ['bin/counsel.mjs', 'install'], { env: { ...process.env, HOME: homeDir } })).status, 1, 'the command says it did not all work');
  assert.equal(read('.claude/settings.json'), '{ "model": ');
  assert.ok(json('.codex/hooks.json').hooks.Stop);
});

test('nothing is created for clients that are not there', () => {
  const homeDir = folder('home');
  assert.deepEqual(install({ homeDir }).installed, []);
  assert.ok(!existsSync(join(homeDir, '.claude')));
});
