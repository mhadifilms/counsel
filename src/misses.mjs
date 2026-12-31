/**
 * What Counsel missed: problems other review bots found on commits Counsel passed.
 * Each review collects them and shows them to the reviewer.
 */
import { execFile } from 'node:child_process';
import { homedir } from 'node:os';
import { promisify } from 'node:util';
import { recordOutcome, repoRows } from './record.mjs';

const run = promisify(execFile);

/** When each commit first passed a pre-PR review. */
function passedCommits(rows) {
  const passed = new Map();
  for (const r of rows) if (r.hook === 'Review' && r.prePr && r.action === 'proceed' && r.commit && !passed.has(r.commit)) passed.set(r.commit, r.ts);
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

/**
 * Asks GitHub for comments since the last successful check, or since the first passed review, and records new misses.
 * Both read the pull request at the same time, so a bot can comment before Counsel passes that commit: hence a day more.
 */
export async function collectMisses(cwd, { fromStart = false, homeDir = homedir(), signal, fetchPage = askGitHub } = {}) {
  const options = { homeDir };
  const rows = repoRows(cwd, { ...options, all: true });
  const passed = passedCommits(rows);
  const checkedAt = new Date().toISOString();
  if (passed.size === 0) return { passed: 0, checkedAt };
  const lastCheck = fromStart ? null : rows.findLast((r) => r.missesCheckedAt)?.missesCheckedAt;
  const since = new Date(Date.parse(lastCheck || [...passed.values()].sort()[0]) - 86_400_000).toISOString();
  const seen = new Set(knownMisses(cwd, options).map((r) => r.url));
  try {
    for (let page = 1; ; page += 1) {
      const comments = await fetchPage(cwd, page, since, signal);
      for (const c of comments) {
        const counts = c.user?.type === 'Bot' && !c.in_reply_to_id && passed.has(c.original_commit_id);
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
