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
import { gitCall } from './shell.mjs';

const CLI = fileURLToPath(new URL('../bin/counsel.mjs', import.meta.url));
const MOVES_BRANCH = new Set('commit switch checkout reset merge rebase cherry-pick revert pull am update-ref'.split(' '));
const PROTECTED = /^(?:main|master|dev|prod|production)$/;
const PUSH_VALUE_FLAGS = /^(?:-o|--push-option|--receive-pack|--exec|--repo)$/;
const PR_VALUE_FLAGS = /^(?:-[aBbFHlmprRtT]|--(?:assignee|base|body|body-file|head|label|milestone|project|repo|reviewer|template|title|recover))$/;

const ask = (dir, ...args) => git(dir, args, { allowFail: true, timeoutMs: 5000 }).trim();
const commitOf = (dir, ref) => ask(dir, 'rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`);
const samePlace = (url) => url.toLowerCase().replace(/^\w+:\/\//, '').replace(/^[^@/]*@/, '').replace(':', '/').replace(/\.git\/?$/, '');

function readPush({ args, dir }, unsure) {
  const push = { what: 'git push', dir, refs: [] };
  const rest = [];
  let harmless = false;
  let onlyTags = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (!a.startsWith('-')) rest.push(a);
    else if (PUSH_VALUE_FLAGS.test(a)) {
      i += 1;
      if (a === '--repo') rest.unshift(args[i]);
    } else if (/^(?:-[a-z]*[dn][a-z]*|--delete|--dry-run)$/.test(a)) harmless = true;
    else if (/^(?:-[a-z]*f[a-z]*|--force)$/.test(a)) push.force = true;
    else if (/^--(?:all|branches|mirror)$/.test(a)) push.all = true;
    else if (a === '--tags') onlyTags = true;
  }
  [push.remote, ...push.refs] = rest;
  push.unsure = push.refs.some((ref) => unsure.includes(ref));
  return harmless || (onlyTags && push.refs.length === 0) ? null : push;
}

function readPullRequest({ words, unsure, cwd }) {
  const at = words.indexOf('pr');
  // The repository may be named before the subcommand.
  if (!/(?:^|\/)gh$/.test(words[0] || '') || !/^(?:create|new)$/.test(words[at + 1] || '') || (at > 1 && !/^(?:-R|--repo)/.test(words[1]))) return null;
  const pr = { what: 'gh pr create', dir: cwd, pr: true };
  for (let i = 1; i < words.length; i += 1) {
    const [, flag, joined] = /^(--?[\w-]+)(?:=([\s\S]*))?$/.exec(words[i]) || [];
    if (!flag || (joined === undefined && !PR_VALUE_FLAGS.test(flag))) continue;
    const value = joined ?? words[(i += 1)];
    if (flag === '-H' || flag === '--head') {
      pr.head = value;
      pr.unsure = unsure.includes(value);
    }
    if (flag === '-R' || flag === '--repo') pr.repo = value;
  }
  return pr;
}

/** The pushes and new pull requests in a list of shell commands. */
export function publications(commands) {
  const found = [];
  let after = null;
  for (const command of commands) {
    const call = gitCall(command);
    if (call && (MOVES_BRANCH.has(call.name) || (call.name === 'branch' && call.args.some((a) => /^-(?:[fmMcC]|-(?:force|move|copy)$)/.test(a))))) after = call.name;
    const publication = call?.name === 'push' ? readPush(call, command.unsure) : readPullRequest(command);
    if (publication) found.push({ ...publication, after });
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
  return {
    what: name,
    dir: folder || cwd,
    pr: true,
    head: first('head_branch', 'headBranch', 'head', 'source_branch', 'branch'),
    repo: /^[\w.-]+\/[\w.-]+$/.test(named || '') ? named : undefined,
  };
}

/** Without a branch name, some Git settings send every branch. */
const sendsAll = (root, { pr, refs }, remote) =>
  !pr && refs.length === 0 && (ask(root, 'config', '--get', 'push.default') === 'matching' || ask(root, 'config', '--type=bool', '--get', `remote.${remote}.mirror`) === 'true');

/** What a push sends: [{ ref, to, force }]. */
function pushedRefs(root, { refs, remote, force }, branch) {
  const configured = () => ask(root, 'config', '--get-all', `remote.${remote}.push`).split('\n').filter(Boolean);
  const upstream = ask(root, 'config', '--get', `branch.${branch}.merge`) || branch;
  const named = refs.length > 0 ? refs : configured();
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
    return Boolean(from) && git(root, ['diff', '--name-only', from, sha, '--']).split('\n').filter(Boolean).every(isNoisePath);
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
  if (pub.after) return stop(`\`git ${pub.after}\` on the same line changes the commit first. Finish that, have the new commit reviewed, then publish it with its own command.`);
  if (pub.all || pub.refs?.includes(':') || sendsAll(root, pub, remote)) return stop('it sends every branch. Push one reviewed branch at a time.');
  if (pub.unsure) return stop('the branch name is only known when it runs. Write the name out.');

  const onRemote = (name) => commitOf(root, `refs/remotes/${remote}/${name}`);
  let sends;
  if (pub.pr) {
    const remotes = ask(root, 'config', '--get-regexp', '^remote\\..*\\.(push)?url$').split('\n').map((line) => {
      const [key, url = ''] = line.split(' ');
      return { name: key.split('.').slice(1, -1).join('.'), url: `/${samePlace(url)}` };
    });
    if (pub.repo && !remotes.some(({ url }) => url.endsWith(`/${samePlace(pub.repo)}`))) return stop(`${root} has no remote for ${pub.repo}. Open it from a checkout of that repository.`);
    const [, owner, head] = /^(?:([^:]*):)?(.*)$/.exec(pub.head || branch);
    if (owner) {
      const fork = remotes.find(({ url }) => url.split('/').at(-2) === owner.toLowerCase());
      if (!fork) return stop(`${root} has no remote of ${owner}, so what ${pub.head} holds is not known. Open it from a checkout that has it.`);
      remote = fork.name;
    }
    const sha = commitOf(root, head) || onRemote(head);
    if (sha && onRemote(head) && onRemote(head) !== sha) return stop(`${head} on ${remote} is not the commit you have here. Push first, then open the pull request.`);
    sends = [{ ref: head, sha }];
  } else {
    sends = pushedRefs(root, { ...pub, remote }, branch).map((s) => ({ ...s, sha: commitOf(root, s.ref) }));
    const forced = sends.find((s) => s.force && PROTECTED.test(s.to));
    if (forced) return stop(`it force-pushes to ${forced.to}, which rewrites history others rely on. Ask the owner.`);
  }

  const base = resolveDefaultBaseRef(root);
  const approved = readApprovedHead(root);
  // A remote can push to another place than it fetches from. Then its branches here say nothing about the target.
  const [fetches, pushes] = [[], ['--push']].map((flag) => ask(root, 'remote', 'get-url', '--all', ...flag, remote).split('\n').map(samePlace).join());
  for (const { ref, to, sha } of sends) {
    if (!sha) return stop(`\`${ref}\` is not a commit in ${root}.`);
    if (!pub.pr && fetches === pushes && onRemote(to) && ask(root, 'rev-list', '--count', `${onRemote(to)}..${sha}`) === '0') continue;
    // A local base says nothing about what others already have.
    if (base?.startsWith('origin/') && onlyGenerated(root, sha, base)) continue;
    if (approved?.headSha === sha && approved.action === 'proceed' && approved.prePr === true) continue;
    return stop(
      `commit ${sha.slice(0, 8)} (${ref === 'HEAD' ? branch : ref}) has not passed a review yet. Call this first:\n` +
        `  counsel_diff(repo="${root}", task="${branch}")\n` +
        `or run: node "${CLI}" diff --repo "${root}" --task "${branch}"\n` +
        'Fix what it finds, commit, and repeat until action is "proceed".',
    );
  }
  return null;
}
