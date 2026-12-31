import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkAction } from '../src/check.mjs';
import { makeBranch, opts, SAFE } from './helpers.mjs';

const callModel = async () => SAFE;
const outcome = (out) => out?.hookSpecificOutput?.permissionDecisionReason || (out?.decision === 'deny' ? out.reason : null);
/** Why this is stopped, or null when it may go. */
const bash = async (cwd, command) => outcome(await checkAction({ session_id: 's', cwd, tool_name: 'Bash', tool_input: { command } }, { ...opts, callModel }));
const goes = async (dir, commands) => { for (const command of commands) assert.equal(await bash(dir, command), null, command); };
const stops = async (dir, commands, why) => { for (const command of commands) assert.match((await bash(dir, command)) || 'it went', why, command); };
const TO_MAIN = /stopped this: it force-pushes to main/;
const UNCLEAR = /which branch it overwrites is not clear. Name the branch/;

test('no push and no pull request waits for a review', async () => {
  const { dir } = makeBranch();
  await goes(dir, [
    'git push', 'git push -u origin feature', 'git push origin HEAD:main', 'git push --all', 'git commit -qm x --allow-empty && git push', 'git push origin $B', 'gh pr create --fill', 'gh pr create -H "$B" --base release --fill',
    'git push --tags --force', 'cd "$X" && git push', 'git switch main && git push', 'git -c push.default=current push',
  ]);
  for (const [tool_name, tool_input] of [['mcp__t3-code__pull_request_create', { cwd: dir }], ['mcp__github__create_pull_request', { head: 'feature' }]]) {
    assert.equal(outcome(await checkAction({ session_id: 's', cwd: dir, tool_name, tool_input }, { ...opts, callModel })), null, tool_name);
  }
});

test('a branch of its own may be rewritten', async () => {
  const { dir } = makeBranch();
  await goes(dir, [
    'git push --force', 'git push -f origin feature', 'git push --force-with-lease origin feature', 'git push origin +feature', 'git push -uf origin HEAD', 'git push --force origin feature:refs/heads/other', 'git push -f origin main:feature',
    'git rebase origin/main && git push --force-with-lease', 'git commit --amend --no-edit && git push -f', 'git fetch origin main && git reset --hard origin/main && git push -f', 'cd "$X" && git push -f origin feature', 'git switch main && git push -f origin feature',
    'git push -f --dry-run origin main', 'git push -fn origin main', 'git push --help', 'git push -f origin :old', 'git -c core.pager=cat push -f', 'grep -rn "git push -f origin main" .', 'git commit -m "git push --force origin main"', 'git push -f -o ci.skip origin feature',
  ]);
});

test('a force-push to a shared branch is stopped, however it is written', async () => {
  const { dir, git } = makeBranch();
  git('config', 'alias.ship', 'push');
  git('config', 'alias.publish', 'ship --force');
  git('config', 'alias.loop', 'loop');
  git('config', 'alias.out', '!git push -f origin main');
  await stops(dir, [
    'git push --force origin main', 'git push -f origin HEAD:main', 'git push origin +feature:main', 'git push -uf origin feature:refs/heads/main', 'git push --force-with-lease=main:abc origin feature:main', 'git push origin +main~0:main', 'git push -f origin feature main',
    'git push --repo origin -f x main', 'git push --receive-pack x -f origin main', 'git push -f4 origin main', "bash -lc 'git push -f origin main'", 'cd / && git push -f origin main', 'cd "$X" && git push -f origin main', "bash <<'EOF'\ngit push -f origin main\nEOF",
    'git ship -f origin main', 'git publish origin main', 'git out', 'git -c alias.x=y -c alias.y=push x -f origin main', `cd / && git -C ${dir} ship -f origin main`,
  ], TO_MAIN);
  await stops(dir, ['git push -f origin x:master', 'git push -f origin dev', 'git push -f origin prod', 'git push -f origin production'], /force-pushes to (?:master|dev|prod|production),/);
  await goes(dir, ['git loop -f origin main']);
  const other = async (event) => outcome(await checkAction(event, { ...opts, callModel, client: 'codex' }));
  assert.match(await other({ cwd: dir, tool_name: 'exec_command', tool_input: { cmd: 'git push -f origin main' } }), TO_MAIN);
  assert.match(await other({ workspacePaths: [dir], toolCall: { name: 'run_command', args: { CommandLine: 'git push -f origin main' } } }), TO_MAIN);
});

test('without a branch name, the Git settings decide', async () => {
  const { dir, git } = makeBranch();
  const forced = ['git push --force', 'git push -f origin'];
  git('branch', '-q', '--set-upstream-to=origin/main');
  await stops(dir, forced, TO_MAIN);
  git('config', 'push.default', 'current');
  await goes(dir, forced);
  git('config', 'push.default', 'matching');
  await stops(dir, forced, UNCLEAR);
  git('config', '--unset', 'push.default');
  git('config', 'remote.origin.push', '+feature:main');
  await stops(dir, ['git push', ...forced], TO_MAIN);
  await goes(dir, ['git push -f origin feature']);
  git('config', 'remote.origin.push', '+refs/heads/*:refs/heads/*');
  await stops(dir, ['git push'], UNCLEAR);
  git('config', '--unset', 'remote.origin.push');
  git('config', 'remote.origin.mirror', 'true');
  await stops(dir, ['git push'], UNCLEAR);
  git('config', '--unset', 'remote.origin.mirror');
  git('switch', '-q', 'main');
  await stops(dir, [...forced, 'git push -f origin HEAD', 'git push -f origin @'], TO_MAIN);
});

test('a forced push whose branch cannot be known is stopped with a way out', async () => {
  const { dir } = makeBranch();
  await stops(dir, [
    'git push -f origin $B', 'git push -f origin "HEAD:$B"', 'git push --mirror', 'git push -f --all', 'git push -f origin :', 'git push origin +:', 'git push -f origin refs/heads/*:refs/heads/*', 'git switch main && git reset --hard x && git push --force', 'git checkout main; git push -f origin HEAD',
    'git branch -M main && git push -f', 'git config remote.origin.push +feature:main && git push --force', 'git config remote.origin.push +feature:main && git push', 'git branch -u origin/main && git push -f', 'git branch --set-upstream-to=origin/main && git push -f', 'git -c remote.origin.push=+feature:main push', 'git -c push.default=upstream push -f', 'cd "$X" && git push -f', 'cd /nowhere && git push -f',
  ], UNCLEAR);
});
