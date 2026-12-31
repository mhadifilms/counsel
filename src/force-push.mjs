/**
 * Stops a force-push to a branch others work on. Every other push may go: whether
 * it needs a review is for the agent and the owner to say.
 */
import { existsSync } from 'node:fs';
import { git } from './discover.mjs';
import { gitCall, readCommands } from './shell.mjs';

const SHARED = /^(?:main|master|dev|prod|production)$/;
/** Git settings that decide what a push sends, and where. */
const SENDS = /^(?:push|remote|branch|url)\./i;
const HAS_VALUE = /^(?:-o|--(?:push-option|receive-pack|exec))$/;
const NEVER_ALIASES = new Set(
  ('add am apply bisect blame branch cat-file checkout cherry-pick clean clone commit config describe diff fetch for-each-ref grep init log ls-files ls-remote ls-tree merge merge-base mv notes pull push rebase remote ' +
    'reset restore rev-list rev-parse revert rm shortlog show show-ref sparse-checkout stash status submodule switch tag update-ref worktree').split(' '),
);

const ask = (dir, ...args) => (dir && existsSync(dir) ? git(dir, args, { allowFail: true, timeoutMs: 5000 }).trim() : '');

/** What a Git command stands for when its name is an alias. */
function withoutAlias(command, depth = 0) {
  const call = gitCall(command);
  if (!call?.name || NEVER_ALIASES.has(call.name) || depth > 5) return [command];
  const key = `alias.${call.name}`;
  const alias = call.settings.find((s) => s.startsWith(`${key}=`))?.slice(key.length + 1) ?? ask(call.dir, 'config', '--get', key);
  if (!alias) return [command];
  const [first, ...more] = readCommands(alias.startsWith('!') ? alias.slice(1) : `git ${alias}`, call.dir);
  if (!first) return [command];
  // An alias can stand for another one, also one that was set on this line.
  const words = [first.words[0], ...(alias.startsWith('!') ? [] : call.settings.flatMap((s) => ['-c', s])), ...first.words.slice(1), ...call.args];
  return [{ ...first, words, unsure: [...first.unsure, ...command.unsure] }, ...more].flatMap((c) => withoutAlias(c, depth + 1));
}

/** Whether a push later on the line, that names no branch, goes somewhere else because of this. */
const changesTarget = ({ name, args }) =>
  /^(?:checkout|switch)$/.test(name) || (name === 'branch' && args.some((a) => /^-(?:[mMu]|-move$|-set-upstream-to)/.test(a))) || (name === 'config' && args.some((a) => SENDS.test(a)));

/** The shared branch this push overwrites, '?' when that cannot be known, or null. */
function overwrites({ args, dir, settings }, unsure, targetChanged) {
  const named = [];
  let [force, all, remote] = [false, false, null];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (!a.startsWith('-')) named.push(a);
    else if (HAS_VALUE.test(a)) i += 1;
    else if (/^--repo(?:=|$)/.test(a)) remote = a.split('=')[1] ?? args[(i += 1)];
    else if (/^(?:-[uqvf46]*[hdn][uqvfhdn46]*|--(?:help|delete|dry-run))$/.test(a)) return null;
    else if (/^(?:-[uqv46]*f[uqvf46]*|--force(?:-with-lease(?:=.*)?)?)$/.test(a)) force = true;
    else if (a === '--mirror') force = all = true;
    else if (/^--(?:all|branches)$/.test(a)) all = true;
    else if (a === '--tags' && args.filter((x) => !x.startsWith('-')).length < 2) return null;
  }
  remote ||= named.shift();

  let refs = named.filter((ref) => ref !== 'tag');
  const setting = (...names) => names.map((name) => ask(dir, 'config', '--get', name)).find(Boolean);
  const branch = () => (targetChanged ? '' : ask(dir, 'rev-parse', '--abbrev-ref', 'HEAD'));
  if (refs.length === 0 && !all) {
    if (targetChanged === 'forced') return '?';
    // Without a branch name, the Git settings say what is sent.
    const onThisLine = settings.filter((s) => SENDS.test(s));
    if (force ? onThisLine.length > 0 : onThisLine.some((s) => /=\+|\.mirror=/.test(s))) return '?';
    const here = branch();
    remote ||= setting(`branch.${here}.pushRemote`, 'remote.pushDefault', `branch.${here}.remote`) || 'origin';
    if (setting(`remote.${remote}.mirror`) === 'true') return '?';
    refs = ask(dir, 'config', '--get-all', `remote.${remote}.push`).split('\n').filter(Boolean);
    if (refs.length === 0 && force) {
      const by = setting('push.default');
      const merge = by !== 'current' && setting(`branch.${here}.merge`);
      if (!here || by === 'matching') return '?';
      refs = [`HEAD:${merge || here}`];
    }
  }
  if (all && force) return '?';
  for (const ref of refs) {
    if (!force && !ref.startsWith('+')) continue;
    if (unsure.includes(ref)) return '?';
    const [from, to = from] = ref.replace(/^\+/, '').split(':');
    if (!from && to) continue; // ":branch" only deletes
    const target = (/^(?:HEAD|@)$/.test(to) ? branch() : to).replace(/^refs\/heads\//, '');
    if (!target || target.includes('*')) return '?';
    if (SHARED.test(target)) return target;
  }
  return null;
}

/** Why one of these commands must not run, or null. */
export function forcePush(commands) {
  let targetChanged = ''; // 'forced' when a setting made on this line forces every push
  for (const command of commands.flatMap((c) => withoutAlias(c))) {
    const call = gitCall(command);
    if (!call) continue;
    if (changesTarget(call)) targetChanged = targetChanged === 'forced' || (call.name === 'config' && call.args.some((a) => a.startsWith('+'))) ? 'forced' : 'yes';
    const branch = call.name === 'push' ? overwrites(call, command.unsure, targetChanged) : null;
    if (branch === '?') return 'it force-pushes, and which branch it overwrites is not clear. Name the branch: git push --force-with-lease origin my-branch.';
    if (branch) return `it force-pushes to ${branch}, which rewrites history others rely on.`;
  }
  return null;
}
