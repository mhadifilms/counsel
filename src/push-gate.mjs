/**
 * Holds back a push or a new pull request until the commit has passed a review.
 * Every pushed ref is resolved to a commit. It may go when its branch on the
 * remote already has it, when it changes only generated files, or when the
 * review approved exactly that commit.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { readApprovedHead } from './counsel.mjs';
import { git, isNoisePath, resolveDefaultBaseRef } from './discover.mjs';
import { gitCall, readCommands } from './shell.mjs';

const CLI = fileURLToPath(new URL('../bin/counsel.mjs', import.meta.url));
const MOVES_BRANCH = new Set('commit switch checkout reset merge rebase cherry-pick revert pull am update-ref'.split(' '));
/** Git settings that decide what a push sends, and where. */
const SENDS = /^(?:push|remote|branch|url)\./i;
const PROTECTED = /^(?:main|master|dev|prod|production)$/;
/** Options that change nothing about what is sent. One that is not known here is not guessed at: see `unclear`. */
const PUSH_PLAIN = /^(?:-[uqv46]+|--(?:set-upstream|quiet|verbose|(?:no-)?(?:progress|verify|thin|follow-tags|atomic|force-if-includes)|porcelain|ipv[46]|(?:push-option|signed)=.*))$/;
const PR_VALUE = /^(?:(-[aBbFHlmprRTt])=?([\s\S]+)?|(--(?:assignee|base|body|body-file|head|label|milestone|project|repo|reviewer|template|title|recover))(?:=([\s\S]*))?)$/;
const HELP = /^(?:-h|--help)$/;
const PR_PLAIN = /^(?:-[defw]+|--(?:draft|editor|fill|fill-first|fill-verbose|no-maintainer-edit|web|dry-run)(?:=.*)?)$/;

const ask = (dir, ...args) => git(dir, args, { allowFail: true, timeoutMs: 5000 }).trim();
const commitOf = (dir, ref) => ask(dir, 'rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`);
const samePlace = (url) => url.toLowerCase().replace(/^\w+:\/\//, '').replace(/^[^@/]*@/, '').replace(':', '/').replace(/\.git\/?$/, '');

function readPush({ args, dir, settings }, unsure) {
  const push = { what: 'git push', dir, unclear: settings.find((s) => SENDS.test(s)) };
  const rest = [];
  let harmless = false;
  let onlyTags = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (HELP.test(a)) return null;
    if (!a.startsWith('-')) rest.push(a);
    else if (/^(?:-o|--push-option)$/.test(a)) i += 1;
    else if (/^--repo(?:=|$)/.test(a)) push.remote = a.split('=')[1] ?? args[(i += 1)];
    else if (/^(?:-[uqv]*[dn][uqvdn]*|--delete|--dry-run)$/.test(a)) harmless = true;
    else if (/^(?:-[uqv]*f[uqvf]*|--force(?:-with-lease(?:=.*)?)?)$/.test(a)) push.force = true;
    else if (/^--(?:all|branches|mirror)$/.test(a)) push.all = true;
    else if (a === '--tags') onlyTags = true;
    else if (!PUSH_PLAIN.test(a)) push.unclear = a;
  }
  push.remote ||= rest.shift();
  push.refs = rest;
  push.unclear ||= rest.find((ref) => unsure.includes(ref));
  return !push.unclear && (harmless || (onlyTags && push.refs.length === 0)) ? null : push;
}

function readPullRequest({ words, unsure, cwd }) {
  const at = words.indexOf('pr');
  // The repository may be named before the subcommand.
  if (!/(?:^|\/)gh$/.test(words[0] || '') || !/^(?:create|new)$/.test(words[at + 1] || '') || (at > 1 && !/^(?:-R|--repo)/.test(words[1]))) return null;
  const pr = { what: 'gh pr create', dir: cwd, pr: true, byHand: true };
  for (let i = 1; i < words.length; i += 1) {
    if (HELP.test(words[i])) return null;
    const [, short, attached, long, joined] = PR_VALUE.exec(words[i]) || [];
    if (short || long) {
      const value = attached ?? joined ?? words[(i += 1)];
      const field = { '-H': 'head', '--head': 'head', '-R': 'repo', '--repo': 'repo', '-B': 'base', '--base': 'base' }[short || long];
      if (field) pr[field] = value;
      if (field && unsure.includes(words[i])) pr.unclear = value;
    } else if (words[i].startsWith('-') && !PR_PLAIN.test(words[i])) pr.unclear = words[i];
  }
  return pr;
}

/** Whether a Git command can change what a push after it sends. */
const changesWhatIsSent = ({ name, args }) =>
  MOVES_BRANCH.has(name) ||
  (name === 'remote' && /^(?:set-url|rename|remove|rm)$/.test(args[0])) ||
  (name === 'branch' && args.some((a) => /^-(?:[fmMcC]|-(?:force|move|copy)$)/.test(a))) ||
  (name === 'config' && args.some((a) => SENDS.test(a)) && !args.some((a) => /^(?:get|list|--get.*|--list|-l)$/.test(a))) ||
  // "git fetch origin main" only updates what is known of the remote. "a:b" writes the local branch b.
  (name === 'fetch' && args.some((a) => /^\+?[^:@]+:(?!\/\/|refs\/remotes\/)[^:]+$/.test(a)));

const GIT_KNOWN = new Set(('add apply bisect blame cat-file clean clone describe diff fetch for-each-ref grep init log ls-files ls-remote ls-tree merge-base mv notes push remote restore rev-list rev-parse ' +
  'rm shortlog show show-ref sparse-checkout stash status submodule tag worktree config branch').split(' ').concat([...MOVES_BRANCH]));

/** What a Git command stands for when its name is an alias. */
function withoutAlias(command, depth = 0) {
  const call = gitCall(command);
  if (!call?.name || GIT_KNOWN.has(call.name) || depth > 5) return [command];
  const key = `alias.${call.name}`;
  const alias = call.settings.find((s) => s.startsWith(`${key}=`))?.slice(key.length + 1) ?? (call.dir && existsSync(call.dir) ? ask(call.dir, 'config', '--get', key) : '');
  if (!alias) return [command];
  const [first, ...more] = readCommands(alias.startsWith('!') ? alias.slice(1) : `git ${alias}`, call.dir);
  if (!first) return [command];
  // An alias can stand for another one, also one that was set on this line.
  const words = [first.words[0], ...(alias.startsWith('!') ? [] : call.settings.flatMap((s) => ['-c', s])), ...first.words.slice(1), ...call.args];
  return [{ ...first, words, unsure: [...first.unsure, ...command.unsure] }, ...more].flatMap((c) => withoutAlias(c, depth + 1));
}

/** The pushes and new pull requests in a list of shell commands. */
export function publications(commands) {
  const found = [];
  let after = null;
  let fetched = false;
  const pushes = [];
  for (const command of commands.flatMap((c) => withoutAlias(c))) {
    const call = gitCall(command);
    if (call && changesWhatIsSent(call)) after = call.name;
    const publication = call?.name === 'push' ? readPush(call, command.unsure) : readPullRequest(command);
    // Whether a push before it on this line sends the branch it names.
    const pushed = pushes.some((refs) => refs.length === 0 || refs.some((ref) => ['HEAD', publication?.head].includes(ref.replace(/^\+/, '').split(':').pop().replace(/^refs\/heads\//, ''))));
    if (publication) found.push({ ...publication, after, fetched, pushed });
    if (publication?.refs) pushes.push(publication.refs);
    fetched ||= call?.name === 'fetch';
  }
  return found;
}

/** A pull request opened through a connected tool, or null. */
export function toolPublication(toolName, input, cwd) {
  const wrapped = /(?:^|[_.])tool_call$/i.test(toolName);
  const name = wrapped ? String(input.name || '') : toolName;
  if (!/(?:^|[_.])(?:pull_request_create|create_pull_request)$/i.test(name)) return null;
  const a = (wrapped ? input.arguments : input) || {};
  const first = (...keys) => keys.map((k) => a[k]).find((v) => typeof v === 'string' && v.trim())?.trim();
  const folder = [a.cwd, a.workdir, a.repoPath, a.repo_path, a.repo].find((v) => typeof v === 'string' && v.startsWith('/') && existsSync(v));
  const named = first('repository_full_name', 'repo_full_name', 'repository') || (a.owner && a.repo ? `${a.owner}/${a.repo}` : a.repo);
  const head = first('head_branch', 'headBranch', 'head', 'source_branch', 'branch');
  return {
    what: name,
    dir: folder || cwd,
    pr: true,
    // GitHub's own tool uses the branch as it is there. The one of T3 Code pushes it first.
    byHand: /create_pull_request$/i.test(name),
    head,
    headRepo: head && first('head_repo', 'head_repository', 'source_repo'),
    base: first('base_branch', 'baseBranch', 'base', 'target_branch'),
    repo: /^[\w.-]+\/[\w.-]+$/.test(named || '') ? named : undefined,
  };
}

/** A lone colon, and without a branch name some Git settings, send every branch. */
const sendsAll = (root, { all, refs }, remote) =>
  all || refs.some((ref) => /^\+?:$/.test(ref)) || (refs.length === 0 && (ask(root, 'config', '--get', 'push.default') === 'matching' || ask(root, 'config', '--type=bool', '--get', `remote.${remote}.mirror`) === 'true'));

/** What a push sends: [{ ref, to, force }]. */
function pushedRefs(root, { refs: named, force }, branch) {
  const upstream = (ask(root, 'config', '--get', 'push.default') !== 'current' && ask(root, 'config', '--get', `branch.${branch}.merge`)) || branch;
  return (named.length > 0 ? named : [`HEAD:${upstream}`])
    .filter((ref) => ref !== 'tag')
    .map((ref) => {
      const [from, to = from] = ref.replace(/^\+/, '').split(':');
      return { ref: from, to: (to === 'HEAD' ? branch : to).replace(/^refs\/heads\//, ''), force: force || ref.startsWith('+') };
    })
    .filter(({ ref }) => ref); // ":branch" only deletes
}

function onlyGenerated(root, sha, base) {
  const from = ask(root, 'merge-base', base, sha);
  try {
    return Boolean(from) && git(root, ['diff', '--no-renames', '--name-only', from, sha, '--']).split('\n').filter(Boolean).every(isNoisePath);
  } catch {
    return false;
  }
}

/** Whether a review from `reviewed` to `sha` also saw what is new since `start`. It did not when a file differs between the two starts: the branch may have put the old one back. */
function sawAll(root, reviewed, start, sha, stacked) {
  if (ask(root, 'cat-file', '-t', reviewed) === 'tree') return true; // from the very beginning
  if (ask(root, 'rev-list', '--count', `${start}..${reviewed}`) !== '0') return false;
  // A stacked branch was reviewed from the default one, with everything below it.
  if (stacked) return true;
  const files = (from, to) => git(root, ['diff', '--no-renames', '--name-only', from, to, '--']).split('\n').filter(Boolean);
  try {
    const moved = new Set(files(reviewed, start));
    return !files(start, sha).some((file) => moved.has(file));
  } catch {
    return false;
  }
}

/** Why this publication must wait, or null when it may go. */
export function holdBack(pub) {
  const stop = (why) => `Counsel held back \`${pub.what}\`: ${why}`;
  if (!pub.dir) return stop('it is not clear which repository this is. Name the folder: git -C /full/path push.');
  const root = existsSync(pub.dir) && ask(pub.dir, 'rev-parse', '--show-toplevel');
  if (!root) return stop(`no Git checkout was found at ${pub.dir}. Run it from the checkout that was reviewed.`);
  const branch = ask(root, 'rev-parse', '--abbrev-ref', 'HEAD');
  const setting = (...names) => names.map((name) => ask(root, 'config', '--get', name)).find(Boolean);
  let remote = pub.remote || setting(`branch.${branch}.pushRemote`, 'remote.pushDefault', `branch.${branch}.remote`) || 'origin';
  if (pub.after) return stop(`\`git ${pub.after}\` on the same line can change what is sent. Finish that, have the new commit reviewed, then publish it with its own command.`);
  if (pub.unclear) return stop(`\`${pub.unclear}\` leaves it unclear what is sent. Write it plainly, for example: ${pub.pr ? 'gh pr create --head my-branch --fill' : 'git push origin my-branch'}`);
  // Without a branch name, the ones set for this remote are sent.
  const refs = pub.refs?.length === 0 ? ask(root, 'config', '--get-all', `remote.${remote}.push`).split('\n').filter(Boolean) : pub.refs;
  if (!pub.pr && sendsAll(root, { ...pub, refs }, remote)) return stop('it sends every branch. Push one reviewed branch at a time.');

  const onRemote = (name, on = remote) => commitOf(root, `refs/remotes/${on}/${name}`);
  const defaultBase = resolveDefaultBaseRef(root);
  let sends;
  let target = null;
  if (pub.pr) {
    const remotes = ask(root, 'config', '--get-regexp', '^remote\\..*\\.(push)?url$').split('\n').map((line) => {
      const [key, url = ''] = line.split(' ');
      return { name: key.split('.').slice(1, -1).join('.'), url: `/${samePlace(url)}` };
    });
    const named = pub.repo && remotes.find(({ url }) => url.endsWith(`/${samePlace(pub.repo)}`));
    if (pub.repo && !named) return stop(`${root} has no remote for ${pub.repo}. Open it from a checkout of that repository.`);
    const [, owner, head] = /^(?:([^:]*):)?(.*)$/.exec(pub.head || branch);
    const from = pub.headRepo || owner;
    if (from) {
      const fork = remotes.find(({ url }) => (pub.headRepo ? url.endsWith(`/${samePlace(from)}`) : url.split('/').at(-2) === owner.toLowerCase()));
      if (!fork) return stop(`${root} has no remote of ${from}, so what ${pub.head} holds is not known. Open it from a checkout that has it.`);
      remote = fork.name;
    }
    // A branch that is named is not pushed by gh, so without a push before it on this line it must be there already.
    const mustBeThere = from || (named && pub.head && named.name !== remote) || (pub.byHand && pub.head && !pub.pushed);
    if (!from && named && pub.head) remote = named.name;
    if (mustBeThere && !onRemote(head)) return stop(`what ${pub.head} holds on ${remote} is not known here. Push it if you have not, then run git fetch ${remote} ${head}:refs/remotes/${remote}/${head}`);
    const sha = commitOf(root, head) || onRemote(head);
    if (sha && onRemote(head) && onRemote(head) !== sha) return stop(`${head} on ${remote} is not the commit you have here. Push first, then open the pull request.`);
    sends = [{ ref: head, sha }];
    // A pull request into another branch than the default one can show more than was reviewed.
    const into = named?.name || 'origin';
    if (pub.base && onRemote(pub.base, into)) target = `${into}/${pub.base}`;
    else if (pub.base && defaultBase?.split('/').slice(1).join('/') !== pub.base && defaultBase !== pub.base) {
      return stop(`what ${pub.base} holds is not known here. Run git fetch ${into} ${pub.base}:refs/remotes/${into}/${pub.base} first.`);
    }
  } else {
    sends = pushedRefs(root, { ...pub, refs }, branch).map((s) => ({ ...s, sha: commitOf(root, s.ref) }));
    const forced = sends.find((s) => s.force && PROTECTED.test(s.to));
    if (forced) return stop(`it force-pushes to ${forced.to}, which rewrites history others rely on. Ask the owner.`);
    const moving = pub.fetched && sends.find((s) => s.ref.startsWith('FETCH_HEAD') || commitOf(root, `refs/remotes/${s.ref.replace(/^(?:refs\/)?remotes\//, '')}`));
    if (moving) return stop(`\`git fetch\` on the same line can change ${moving.ref}. Finish that, have it reviewed, then publish it with its own command.`);
  }

  const base = target || defaultBase;
  const approved = readApprovedHead(root);
  // A remote can push to another place than it fetches from. Then its branches here say nothing about the target.
  const [fetches, pushes] = [[], ['--push']].map((flag) => ask(root, 'remote', 'get-url', '--all', ...flag, remote).split('\n').map(samePlace).join());
  for (const { ref, to, sha } of sends) {
    if (!sha) return stop(`\`${ref}\` is not a commit in ${root}.`);
    if (!pub.pr && fetches === pushes && onRemote(to) && ask(root, 'rev-list', '--count', `${onRemote(to)}..${sha}`) === '0') continue;
    // A local base says nothing about what others already have.
    if (base?.startsWith('origin/') && onlyGenerated(root, sha, base)) continue;
    if (approved?.headSha === sha && approved.action === 'proceed' && approved.prePr === true) {
      const start = base && ask(root, 'merge-base', base, sha);
      if (!start || start === approved.reviewedBaseSha || sawAll(root, approved.reviewedBaseSha, start, sha, base !== defaultBase)) continue;
      // Where both have commits of their own, only a review from the commit they share covers the two.
      const shared = ask(root, 'merge-base', approved.reviewedBaseSha, start);
      const from = !shared || [start, approved.reviewedBaseSha].includes(shared) ? base : shared;
      return stop(`the review started somewhere else, and against ${base} there is more to see. Call counsel_diff(repo="${root}", task="${branch}", base="${from}") first.`);
    }
    return stop(
      `commit ${sha.slice(0, 8)} (${ref === 'HEAD' ? branch : ref}) has not passed a review yet. Call this first:\n` +
        `  counsel_diff(repo="${root}", task="${branch}")\n` +
        `or run: node "${CLI}" diff --repo "${root}" --task "${branch}"\n` +
        'Fix what it finds, commit, and repeat until action is "proceed".',
    );
  }
  return null;
}
