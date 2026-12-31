import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkAction } from '../src/check.mjs';
import { diff } from '../src/counsel.mjs';
import { folder, gitIn, makeBranch, makeRepo, opts, PASS, put, reviewer, SAFE } from './helpers.mjs';

const callModel = async () => SAFE;
const outcome = (out) => out?.hookSpecificOutput?.permissionDecisionReason || (out?.decision === 'deny' ? out.reason : null);
/** Why this waits, or null when it may go. */
const bash = async (cwd, command) => outcome(await checkAction({ session_id: 's', cwd, tool_name: 'Bash', tool_input: { command } }, { ...opts, callModel }));
const tool = async (cwd, tool_name, tool_input = {}) => outcome(await checkAction({ session_id: 's', cwd, tool_name, tool_input }, { ...opts, callModel }));
const approve = async (dir, more = {}) => {
  const result = await diff({ repo: dir, task: 'feature', goal: 'g', runReviewer: reviewer(PASS), ...more });
  assert.equal(result.approved, true, JSON.stringify(result));
};
const UNREVIEWED = /has not passed a review yet[\s\S]*counsel_diff\(repo="[\s\S]*bin\/counsel\.mjs" diff --repo/;

test('a push waits for a review of exactly this commit, in every client', async () => {
  const { dir, commit } = makeBranch();
  assert.match(await bash(dir, 'git push -u origin feature'), UNREVIEWED);
  assert.match(outcome(await checkAction({ cwd: dir, tool_name: 'exec_command', tool_input: { cmd: 'git push' } }, { ...opts, callModel, client: 'codex' })), UNREVIEWED);
  assert.match(outcome(await checkAction({ workspacePaths: [dir], toolCall: { name: 'run_command', args: { CommandLine: 'gh pr create --fill' } } }, { ...opts, callModel })), UNREVIEWED);

  await approve(dir);
  assert.equal(await bash(dir, 'git push -u origin feature'), null);
  assert.equal(await bash(dir, 'gh pr create --fill'), null);
  commit({ 'a.js': 'export const a = 3;\n' });
  assert.match(await bash(dir, 'git push'), UNREVIEWED, 'a new commit needs a new review');
});

test('every ordinary way to push or open a pull request is seen', async () => {
  const { dir } = makeBranch();
  for (const command of [
    'git push', 'cd . && git push', '(git push origin feature)', "bash -lc 'git push'", 'env GIT_TRACE=1 command git push', 'git push origin feature --tags', 'git push --force-with-lease origin feature',
    'git push --all', 'git push --mirror', 'git push -o ci.skip origin feature', 'git push --repo origin feature', `cd / && git -C ${dir} push`, 'git push origin HEAD:refs/heads/x', 'git -c a.b=c push',
    "bash <<'EOF'\ngit push\nEOF", 'if true; then git push; fi', 'npm test && git push 2>&1 | tail -3', 'git push origin main feature',
    'gh pr create --fill', 'gh pr new --fill', 'gh pr create --head feature --title x', 'gh pr create -t "Add x" -b "text"',
  ]) assert.ok(await bash(dir, command), command);
  for (const [name, input] of [
    ['mcp__t3-code__pull_request_create', { cwd: dir }], ['mcp__github__create_pull_request', { head: 'feature' }], ['mcp__t3-code__tool_call', { name: 'pull_request_create', arguments: { title: 'x' } }],
  ]) assert.ok(await tool(dir, name, input), name);
});

test('an alias for push is a push', async () => {
  const { dir, git } = makeBranch();
  git('config', 'alias.st', 'status');
  git('config', 'alias.ship', 'push');
  git('config', 'alias.publish', 'ship');
  git('config', 'alias.loop', 'loop');
  assert.equal(await bash(dir, 'git loop'), null);
  git('config', 'alias.out', '!git push origin feature');
  for (const command of ['git ship origin feature', `git -C ${dir} ship`, 'git out', 'git publish origin feature', 'git -c alias.x=push x origin feature', 'git -c alias.x=y -c alias.y=push x origin feature']) assert.match(await bash(dir, command), UNREVIEWED, command);
  await approve(dir);
  assert.equal(await bash(dir, 'git st && git ship origin feature'), null);
});

test('what only looks like a push is not held back', async () => {
  const { dir } = makeBranch();
  for (const command of [
    'git commit -m "mentions git push"', 'git push --dry-run origin feature', 'git push origin --delete old', 'git push -d origin old', 'git push origin :old', 'git push --tags', 'git push origin main',
    "cat > plan.md <<'EOF'\nThen run:\ngit push origin feature\ngh pr create --fill\nEOF", "python3 - <<'E'\ntext = 'gh pr create'\nE", 'grep -rn "git push" src', 'gh pr view 3', 'gh issue create --title pr', 'git stash push', 'git push --help', 'gh pr create --help', 'gh pr create -h',
  ]) assert.equal(await bash(dir, command), null, command);
  assert.equal(await tool(dir, 'mcp__t3-code__pull_request_read'), null);
});

test('the branch it goes to decides, not whether the commit exists somewhere', async () => {
  const { dir, git } = makeBranch();
  await approve(dir);
  git('push', '-q', 'origin', 'feature');
  put(dir, { '.git/counsel/approved-head.json': '{}' });
  assert.equal(await bash(dir, 'git push origin feature'), null, 'the branch already has it');
  assert.match(await bash(dir, 'git push origin feature:main'), UNREVIEWED, 'main does not');
  assert.match(await bash(dir, 'git push origin HEAD:release'), UNREVIEWED, 'a new branch');
});

test('a remote that pushes elsewhere gets no credit for what was fetched', async () => {
  const { dir, git } = makeBranch();
  git('push', '-q', '-u', 'origin', 'feature');
  assert.equal(await bash(dir, 'git push'), null);
  git('remote', 'set-url', '--push', 'origin', '/somewhere/else');
  assert.match(await bash(dir, 'git push'), UNREVIEWED);
  git('switch', '-q', 'main');
  assert.equal(await bash(dir, 'git push'), null, 'what is on main already has nothing left to review');
});

test('a forced push to a shared branch always waits for the owner', async () => {
  const { dir } = makeBranch();
  await approve(dir);
  for (const command of ['git push --force origin main', 'git push -f origin HEAD:main', 'git push origin +feature:main', 'git push -uf origin feature:master', 'git push --force-with-lease origin main', 'git push --force-with-lease=main:abc origin feature:main', 'git push origin +main~0:main']) assert.match(await bash(dir, command), /force-pushes/, command);
  for (const flag of ['--force', '--force-with-lease']) assert.equal(await bash(dir, `git push ${flag} origin feature`), null, 'its own branch may be rewritten');
});

test('a push without a branch name goes where the Git settings say', async () => {
  const { dir, git } = makeBranch();
  await approve(dir);
  git('branch', '-q', '--set-upstream-to=origin/main');
  assert.match(await bash(dir, 'git push --force origin'), /force-pushes to main/);
  git('config', 'push.default', 'current');
  assert.equal(await bash(dir, 'git push --force origin'), null, 'its own branch');
});

test('a commit made on the same line, or a target nobody can know, is held back with a way out', async () => {
  const { dir, git } = makeBranch();
  await approve(dir);
  assert.match(await bash(dir, 'git commit -qm x --allow-empty && git push'), /`git commit` on the same line/);
  assert.match(await bash(dir, "bash -c 'git switch main' && git push"), /`git switch` on the same line/);
  assert.match(await bash(dir, 'git branch -f other main && git push origin other'), /`git branch` on the same line/);
  assert.match(await bash(dir, 'git fetch origin +main:feature && git push origin feature'), /`git fetch` on the same line/);
  assert.match(await bash(dir, 'git config remote.origin.push other && git push'), /`git config` on the same line/);
  for (const first of ['git branch --show-current', 'git fetch origin main', 'git fetch origin +main:refs/remotes/origin/main', 'git config --get remote.origin.url', 'git config user.name me']) assert.equal(await bash(dir, `${first} && git push origin feature`), null, first);
  assert.match(await bash(dir, 'git -c remote.origin.push=refs/heads/x:refs/heads/x push origin'), /`remote\.origin\.push=\S+` leaves it unclear/);
  assert.equal(await bash(dir, 'git -c core.pager=cat push origin feature'), null);
  assert.match(await bash(dir, 'git push origin $B'), /`\$B` leaves it unclear/);
  assert.match(await bash(dir, 'git push --exec=x origin feature'), /`--exec=x` leaves it unclear/);
  assert.match(await bash(dir, 'gh pr create --unknown x --fill'), /`--unknown` leaves it unclear/);
  assert.match(await bash(dir, 'gh pr create -H "$B" --fill'), /`\$B` leaves it unclear/);
  assert.equal(await bash(dir, 'gh pr create --base main --title "Merge `x` into main" --body "$B"'), null, 'only the branch names matter');
  assert.match(await bash(dir, 'cd "$X" && git push'), /git -C \/full\/path/);
  assert.match(await bash(dir, 'cd /nowhere && git push'), /no Git checkout/);
  for (const first of ['GIT_DIR=/other/.git', 'export GIT_DIR=/other/.git;']) assert.match(await bash(dir, `${first} git push origin feature`), /git -C \/full\/path/);
  assert.equal(await bash(dir, 'export GIT_DIR=/other/.git; unset GIT_DIR; git push origin feature'), null);
  assert.match(await bash(dir, 'env --chdir=/nowhere git push origin feature'), /no Git checkout/);
  assert.match(await bash(dir, 'git remote set-url --push origin /x && git push origin feature'), /`git remote` on the same line/);
  git('fetch', '-q', 'origin', 'main');
  assert.match(await bash(dir, 'git fetch vendor release && git push origin FETCH_HEAD:refs/heads/release'), /`git fetch` on the same line/);
  git('update-ref', 'refs/remotes/vendor/release', 'main');
  git('update-ref', 'refs/remotes/origin/release', 'main');
  assert.equal(await bash(dir, 'git push origin refs/remotes/vendor/release:refs/heads/release'), null);
  assert.match(await bash(dir, 'git fetch vendor && git push origin refs/remotes/vendor/release:refs/heads/release'), /`git fetch` on the same line/);
  assert.equal(await bash('/', `cd ${dir} && git push`), null);
  const typed = (chars) => checkAction({ cwd: dir, tool_name: 'write_stdin', tool_input: { session_id: 1, chars } }, { ...opts, callModel, client: 'codex' });
  assert.match(outcome(await typed('git push\n')), /git -C \/full\/path/, 'only the running shell knows its folder');
  assert.equal(outcome(await typed(`git -C ${dir} push\n`)), null);
});

test('branches and commits other than the current one are looked up by themselves', async () => {
  const { dir, git, commit } = makeBranch();
  await approve(dir);
  git('switch', '-qc', 'other', 'main');
  commit({ 'b.js': '1' });
  assert.equal(await bash(dir, 'git push origin feature'), null);
  assert.match(await bash(dir, 'git push origin other'), UNREVIEWED);
  assert.match(await bash(dir, 'git push origin feature other'), UNREVIEWED);
  assert.match(await bash(dir, 'git push origin nothing'), /is not a commit/);
  for (const command of ['git push --repo=origin other', 'git push --repo origin other', 'git push origin other && gh pr create -Hother --fill']) assert.match(await bash(dir, command), UNREVIEWED, command);
  for (const command of ['gh pr create -Hother --fill', 'gh pr create --head=other --fill']) assert.match(await bash(dir, command), /what other holds on origin/, command);
  for (const command of ['git push origin :', 'git push origin +:']) assert.match(await bash(dir, command), /every branch/, command);
  git('config', 'remote.origin.push', 'refs/heads/other:refs/heads/other');
  git('switch', '-q', 'feature');
  assert.match(await bash(dir, 'git push'), UNREVIEWED, 'the configured branch is sent, not this one');
  git('config', '--unset', 'remote.origin.push');
  assert.equal(await bash(dir, 'git push'), null);
  for (const [key, value] of [['remote.origin.push', ':'], ['push.default', 'matching'], ['remote.origin.mirror', 'true']]) {
    git('config', key, value);
    assert.match(await bash(dir, 'git push'), /every branch/, key);
    assert.equal(await bash(dir, 'git push origin feature'), null);
    git('config', '--unset', key);
  }
});

test('a pull request must show the commit that was reviewed', async () => {
  const { dir, git, commit } = makeBranch();
  await approve(dir);
  git('push', '-q', '-u', 'origin', 'feature');
  commit({ 'a.js': 'export const a = 4;\n' });
  await approve(dir);
  assert.match(await bash(dir, 'gh pr create --fill'), /Push first/);
  git('push', '-q');
  assert.equal(await bash(dir, 'gh pr create --fill'), null);
  assert.equal(await tool(dir, 'mcp__t3-code__pull_request_create', { headBranch: 'feature' }), null);
  assert.match(await bash(dir, 'gh pr create --repo someone/else --fill'), /no remote for someone\/else/);
  assert.match(await bash(dir, 'gh --repo someone/else pr create --fill'), /no remote for someone\/else/);
  git('remote', 'set-url', 'origin', 'git@github.com:Me/App.git');
  assert.equal(await bash(dir, 'gh pr create -R me/app --fill'), null);
  assert.equal(await tool(dir, 'mcp__github__create_pull_request', { owner: 'me', repo: 'app', head: 'feature' }), null);
  assert.equal(await bash(dir, 'gh pr create --head Me:feature --title x'), null);
  assert.match(await bash(dir, 'gh pr create --head alice:feature'), /no remote of alice/, 'the same name, but another branch');
  git('remote', 'add', 'alice', 'https://github.com/alice/app');
  assert.match(await bash(dir, 'gh pr create --head alice:feature'), /git fetch alice feature:/);
  assert.match(await bash(dir, 'gh pr create -R alice/app -H feature --fill'), /git fetch alice feature:/, 'its branch is not this one');
  assert.match(await tool(dir, 'mcp__github__create_pull_request', { repository_full_name: 'me/app', head_repo: 'alice/app', head: 'feature' }), /git fetch alice feature:/);
  git('remote', 'add', 'copy', 'https://github.com/me/app-copy');
  assert.match(await tool(dir, 'mcp__github__create_pull_request', { repository_full_name: 'me/app', head_repo: 'me/app-copy', head: 'feature' }), /git fetch copy feature:/, 'the whole name counts, not only the owner');
  git('update-ref', 'refs/remotes/alice/feature', 'main');
  assert.match(await bash(dir, 'gh pr create --head alice:feature'), /feature on alice is not the commit/);
  assert.match(await tool(dir, 'mcp__github__create_pull_request', { owner: 'alice', repo: 'app', head: 'feature', base: 'main' }), /feature on alice is not the commit/, 'the branch of the repository that is named');
  git('update-ref', 'refs/remotes/alice/feature', 'feature');
  git('update-ref', 'refs/remotes/alice/main', git('commit-tree', '-m', 'old', 'main^{tree}'));
  assert.equal(await bash(dir, 'gh pr create --head alice:feature --base main --fill'), null, 'the base is the one of the main repository, not of the fork');
});

test('a pull request into an older branch needs a review that starts there', async () => {
  const { dir, git, commit } = makeRepo({ remote: true });
  git('push', '-q', 'origin', 'main:release');
  commit({ 'b.js': 'only on main' });
  git('push', '-q', 'origin', 'main');
  git('switch', '-qc', 'feature');
  commit({ 'a.js': 'export const a = 2;\n' });
  await approve(dir);
  assert.equal(await bash(dir, 'gh pr create --base main --fill'), null);
  assert.match(await bash(dir, 'gh pr create --base release --fill'), /base="origin\/release"/);
  assert.match(await tool(dir, 'mcp__t3-code__pull_request_create', { baseBranch: 'release' }), /base="origin\/release"/);
  const seen = {};
  await approve(dir, { base: 'origin/release', runReviewer: reviewer(PASS, seen) });
  assert.equal(seen.question.fullAudit, true, 'the earlier review started later');
  assert.equal(await bash(dir, 'gh pr create -B release --fill'), null);
  assert.match(await bash(dir, 'gh pr create -B older --fill'), /what older holds is not known here/);
});

test('a review that started from an older branch does not hide work of main that was put back', async () => {
  const { dir, git, commit } = makeRepo({ remote: true });
  git('push', '-q', 'origin', 'main:release');
  commit({ 'a.js': 'export const a = 2;\n' });
  git('push', '-q', 'origin', 'main');
  git('switch', '-qc', 'feature');
  commit({ 'b.js': '1' });
  await approve(dir, { base: 'origin/release' });
  assert.equal(await bash(dir, 'git push origin feature'), null, 'it saw everything');
  commit({ 'a.js': 'export const a = 1;\n' });
  await approve(dir, { base: 'origin/release' });
  assert.match(await bash(dir, 'git push origin feature'), /base="origin\/main"/);
  await approve(dir);
  assert.equal(await bash(dir, 'git push origin feature'), null);
});

test('a stacked pull request needs no second review, also when both branches change the same file', async () => {
  const { dir, git, commit } = makeBranch();
  git('push', '-q', 'origin', 'feature');
  git('switch', '-qc', 'second');
  commit({ 'a.js': 'export const a = 3;\n' });
  await approve(dir);
  git('push', '-q', '-u', 'origin', 'second');
  assert.equal(await bash(dir, 'gh pr create --base feature --fill'), null);
  assert.equal(await bash(dir, 'gh pr create --base main --head second --fill'), null);
  git('update-ref', '-d', 'refs/remotes/origin/second');
  for (const why of [await bash(dir, 'gh pr create --head second --fill'), await tool(dir, 'mcp__github__create_pull_request', { head: 'second' })]) {
    const fetch = /git fetch (\S+ \S+)$/.exec(why);
    assert.ok(fetch, why);
    git('fetch', '-q', ...fetch[1].split(' '));
    assert.equal(await bash(dir, 'gh pr create --head second --fill'), null, 'the advice helps, also in a clone of one branch');
    git('update-ref', '-d', 'refs/remotes/origin/second');
  }
  assert.equal(await tool(dir, 'mcp__t3-code__pull_request_create', { head: 'second' }), null, 'it pushes the branch itself');
});

test('a branch that brings main into dev can be approved by following the advice', async () => {
  const { dir, git, commit } = makeRepo({ remote: true });
  git('switch', '-qc', 'dev');
  commit({ 'dev.js': '1' });
  git('push', '-q', 'origin', 'dev');
  git('switch', '-q', 'main');
  commit({ 'fix.js': '1' });
  git('push', '-q', 'origin', 'main');
  git('switch', '-qc', 'sync', 'dev');
  git('merge', '-q', '--no-edit', 'main');
  await approve(dir);
  git('push', '-q', '-u', 'origin', 'sync');
  const why = await bash(dir, 'gh pr create --base dev --fill');
  await approve(dir, { base: /base="([^"]+)"/.exec(why)[1] });
  assert.equal(await bash(dir, 'gh pr create --base dev --fill'), null);
  assert.equal(await bash(dir, 'gh pr create --base main --fill'), null);
  git('update-ref', '-d', 'refs/remotes/origin/sync');
  assert.match(await bash(dir, 'git push origin main && gh pr create --head sync --fill'), /git fetch origin sync:/, 'another branch was pushed');
});

test('generated files need no review, but only against the published main', async () => {
  const { dir, git, commit } = makeRepo({ remote: true });
  git('switch', '-qc', 'lock');
  commit({ 'package-lock.json': '{"a":1}' });
  assert.equal(await bash(dir, 'git push origin lock'), null);
  git('switch', '-qc', 'moved');
  mkdirSync(join(dir, 'build'));
  git('mv', 'a.js', 'build/a.js');
  commit({});
  assert.match(await bash(dir, 'git push origin moved'), UNREVIEWED, 'source that moves into a generated folder is gone from where it was');
  const seen = {};
  await approve(dir, { runReviewer: reviewer(PASS, seen) });
  assert.match(seen.question?.diff || '', /a\.js/);
  git('remote', 'remove', 'origin');
  git('remote', 'add', 'origin', folder('empty'));
  assert.match(await bash(dir, 'git push origin lock'), UNREVIEWED, 'a main that was never published says nothing');
});

test('a brand-new repository: held back, reviewed, then pushed', async () => {
  const { dir, git } = makeRepo();
  const bare = folder('empty');
  gitIn(bare)('init', '-q', '--bare', '-b', 'main');
  git('remote', 'add', 'origin', bare);
  assert.match(await bash(dir, 'git push -u origin main'), UNREVIEWED);
  const seen = {};
  const result = await diff({ repo: dir, task: 'main', goal: 'g', runReviewer: reviewer(PASS, seen) });
  assert.deepEqual([result.action, result.approved, result.reviewed.split('...')[0]], ['proceed', true, 'everything']);
  assert.match(seen.question.diff, /export const a = 1/, 'the first commit was reviewed too');
  assert.equal(await bash(dir, 'git push -u origin main'), null);
  git('push', '-q', '-u', 'origin', 'main');
  assert.equal(gitIn(bare)('rev-parse', 'main'), git('rev-parse', 'HEAD'));
});
