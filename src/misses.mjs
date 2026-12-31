/**
 * What Counsel missed: problems other review bots found on commits Counsel had
 * already passed. Each pre-PR review collects them and shows them to the reviewer.
 */
import { execFile } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { recordOutcome, repoRows, resolveCommonDir } from './record.mjs';

const run = promisify(execFile);
const list = (dir) => (existsSync(dir) ? readdirSync(dir) : []);

/** When each commit first passed a pre-PR review: from the record, and from review rounds saved before there was one. */
function passedCommits(cwd, rows) {
  const passed = new Map();
  const add = (commit, at) => {
    if (commit && at && !(passed.get(commit) <= at)) passed.set(commit, at);
  };
  for (const r of rows) if (r.hook === 'Review' && r.prePr && r.action === 'proceed') add(r.commit, r.ts);
  const common = resolveCommonDir(cwd);
  const stores = [common, ...list(join(common, 'worktrees')).map((name) => join(common, 'worktrees', name))].map((dir) => join(dir, 'counsel'));
  for (const store of stores) {
    for (const task of list(store)) {
      try {
        for (const round of JSON.parse(readFileSync(join(store, task, 'prepr-rounds.json'), 'utf8'))) {
          if (round.verdict === 'PASS') add(round.headSha, round.timestamp);
        }
      } catch {
        // Not a task folder, or no saved rounds.
      }
    }
  }
  return passed;
}

function titleOf(body) {
  const text = String(body).replace(/<[^>]+>/g, '');
  const line = /\*\*(.+?)\*\*/.exec(text)?.[1] || text.split('\n').find((l) => l.trim()) || '';
  return line.replace(/^#+\s*/, '').trim().slice(0, 160);
}

const askGitHub = async (cwd, page, since, signal) => {
  const path = `repos/{owner}/{repo}/pulls/comments?sort=created&direction=desc&per_page=100&page=${page}&since=${since}`;
  signal?.throwIfAborted();
  const asking = run('gh', ['api', path], { cwd, timeout: 8000, maxBuffer: 32 * 1024 * 1024 });
  // Not execFile's own `signal`: when `gh` is not installed, that stops this whole process group instead.
  signal?.addEventListener('abort', () => asking.child.pid && asking.child.kill(), { once: true });
  const { stdout } = await asking;
  return JSON.parse(stdout);
};

/** Every miss recorded for this repository, oldest first. Two reviews can record the same comment, so the link decides. */
export function knownMisses(cwd, options = {}) {
  const rows = repoRows(cwd, { ...options, all: true }).filter((r) => r.hook === 'Miss');
  return [...new Map(rows.map((r) => [r.url, r])).values()].sort((a, b) => (a.foundAt < b.foundAt ? -1 : 1));
}

/** Asks GitHub for comments since the last successful check, or since the first passed review, and records new misses. */
export async function collectMisses(cwd, { fromStart = false, homeDir = homedir(), env = process.env, signal, fetchPage = askGitHub } = {}) {
  const options = { homeDir, env };
  const rows = repoRows(cwd, { ...options, all: true });
  const passed = passedCommits(cwd, rows);
  const checkedAt = new Date().toISOString();
  if (passed.size === 0) return { passed: 0, checkedAt };
  const lastCheck = fromStart ? null : rows.findLast((r) => r.missesCheckedAt)?.missesCheckedAt;
  const since = lastCheck || [...passed.values()].sort()[0];
  const seen = new Set(knownMisses(cwd, options).map((r) => r.url));
  try {
    for (let page = 1; ; page += 1) {
      const comments = await fetchPage(cwd, page, since, signal);
      for (const c of comments) {
        const counts = c.user?.type === 'Bot' && !c.in_reply_to_id && Date.parse(c.created_at) > Date.parse(passed.get(c.original_commit_id));
        if (!counts || seen.has(c.html_url)) continue;
        seen.add(c.html_url);
        const saved = recordOutcome({ hook: 'Miss', commit: c.original_commit_id, file: c.path, line: c.original_line, title: titleOf(c.body), url: c.html_url, foundAt: c.created_at }, cwd, options);
        if (!saved) return { passed: passed.size, error: 'The record could not be written.' };
      }
      if (comments.length < 100) return { passed: passed.size, checkedAt };
    }
  } catch (err) {
    return { passed: passed.size, error: `GitHub could not be read: ${String(err.stderr || err.message).trim().slice(0, 200)}` };
  }
}
