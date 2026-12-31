/**
 * The one record every part of Counsel shares: what it stopped, warned about,
 * reminded an agent of, agreed in a plan, found in a review, and missed.
 * Rows are matched by repository and branch, so each part can use what another saw.
 */
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { git } from './discover.mjs';
import { appendAuditRecord, getRecordPath, resolveGitDir, resolveRepoRoot } from './guard-config.mjs';
import { sha256 } from './jev.mjs';

const TAIL_BYTES = 1024 * 1024;

/** The Git folder a checkout shares with all its worktrees. */
export function resolveCommonDir(cwd) {
  const gitDir = resolveGitDir(resolveRepoRoot(cwd));
  if (!gitDir) return null;
  const file = join(gitDir, 'commondir');
  return existsSync(file) ? resolve(gitDir, readFileSync(file, 'utf8').trim()) : gitDir;
}

/** Repository and branch of a folder, read from Git's own files so a hook starts no process. */
export function whereIs(cwd) {
  try {
    const gitDir = resolveGitDir(resolveRepoRoot(cwd));
    const common = resolveCommonDir(cwd);
    if (!common) return null;
    const head = readFileSync(join(gitDir, 'HEAD'), 'utf8').trim();
    return { repo: basename(common) === '.git' ? dirname(common) : common, branch: head.replace(/^ref: refs\/heads\//, '') };
  } catch {
    return null;
  }
}

/** Fingerprint of everything in the checkout that a review can judge. */
export function workState(root) {
  const read = (...args) => git(root, args, { allowFail: true, timeoutMs: 3000 });
  const untracked = read('ls-files', '-o', '-z', '--exclude-standard').split('\0').filter(Boolean).map((path) => {
    const st = statSync(join(root, path), { throwIfNoEntry: false });
    return `${path} ${st?.size} ${st?.mtimeMs}`;
  });
  return sha256([read('rev-parse', 'HEAD'), read('diff', '--no-ext-diff', 'HEAD'), ...untracked].join('\0'));
}

/** Rows about this repository, oldest first. Unless asked for all, reads only the end of the file, so a hook stays fast. */
export function repoRows(cwd, { homeDir = homedir(), env = process.env, all = false } = {}) {
  const here = whereIs(cwd);
  const file = getRecordPath(homeDir, env);
  if (!here || !existsSync(file)) return [];
  const fd = openSync(file, 'r');
  try {
    const { size } = fstatSync(fd);
    const buf = Buffer.alloc(all ? size : Math.min(size, TAIL_BYTES));
    readSync(fd, buf, 0, buf.length, size - buf.length);
    return buf
      .toString('utf8')
      .split('\n')
      .flatMap((line) => {
        try {
          const row = JSON.parse(line);
          return row.repo === here.repo ? [row] : [];
        } catch {
          return [];
        }
      });
  } finally {
    closeSync(fd);
  }
}

function branchRows(cwd, options) {
  const branch = whereIs(cwd)?.branch;
  return repoRows(cwd, options).filter((row) => row.branch === branch);
}

export function recordOutcome(row, cwd, options) {
  return appendAuditRecord({ ...row, ...whereIs(cwd) }, options);
}

/** Serious findings of the latest review, while the code is still exactly what was reviewed and nobody was reminded yet. */
export function openFindings(cwd, options) {
  const rows = branchRows(cwd, options);
  const last = rows.filter((row) => row.hook === 'Review').at(-1);
  if (last?.action !== 'revise') return [];
  if (rows.some((row) => row.about === 'review findings' && row.remindedAt >= last.ts)) return [];
  const serious = (last.findings || []).filter((f) => f.severity !== 'minor');
  return serious.length > 0 && last.state === workState(resolveRepoRoot(cwd)) ? serious : [];
}

/** What the live checks flagged on this branch, for the reviewer to confirm in the final code. */
export function liveFlags(cwd, options) {
  const seen = new Map();
  for (const row of branchRows(cwd, options)) {
    if (row.hook !== 'PreToolUse' || row.by === 'accountability_lock') continue;
    const flag = { what: row.category || row.rule, target: row.target || row.tool, stopped: row.verdict === 'deny' && row.enforced === true };
    seen.set(`${flag.what} ${flag.target}`, flag);
  }
  return [...seen.values()].slice(-8);
}
