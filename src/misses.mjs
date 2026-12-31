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

/** Commits whose pre-PR review passed: from the record, and from review rounds saved before there was one. */
function passedCommits(cwd, rows) {
  const passed = new Set(rows.filter((r) => r.hook === 'Review' && r.prePr && r.action === 'proceed').map((r) => r.commit));
  const common = resolveCommonDir(cwd);
  const stores = [common, ...list(join(common, 'worktrees')).map((name) => join(common, 'worktrees', name))].map((dir) => join(dir, 'counsel'));
  for (const store of stores) {
    for (const task of list(store)) {
      try {
        for (const round of JSON.parse(readFileSync(join(store, task, 'prepr-rounds.json'), 'utf8'))) {
          if (round.verdict === 'PASS') passed.add(round.headSha);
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

const askGitHub = async (cwd, page) => {
  const path = `repos/{owner}/{repo}/pulls/comments?sort=created&direction=desc&per_page=100&page=${page}`;
  const { stdout } = await run('gh', ['api', path], { cwd, timeout: 8000, maxBuffer: 32 * 1024 * 1024 });
  return JSON.parse(stdout);
};

/** Records new misses and returns every one known for this repository, newest last. */
export async function collectMisses(cwd, { pages = 1, homeDir = homedir(), env = process.env, fetchPage = askGitHub } = {}) {
  const rows = repoRows(cwd, { homeDir, env });
  // Two reviews can find the same comment at once, so the link decides what counts as one miss.
  const known = [...new Map(rows.filter((r) => r.hook === 'Miss').map((r) => [r.url, r])).values()];
  const passed = passedCommits(cwd, rows);
  if (passed.size === 0) return { misses: known, passed: 0 };
  const seen = new Set(known.map((r) => r.url));
  const found = [];
  let error;
  for (let page = 1; page <= pages; page += 1) {
    let comments;
    try {
      comments = await fetchPage(cwd, page);
    } catch (err) {
      error = `GitHub could not be read: ${String(err.stderr || err.message).trim().slice(0, 200)}`;
      break;
    }
    for (const c of comments) {
      if (c.user?.type !== 'Bot' || c.in_reply_to_id || !passed.has(c.original_commit_id) || seen.has(c.html_url)) continue;
      seen.add(c.html_url);
      found.push({ hook: 'Miss', commit: c.original_commit_id, file: c.path, line: c.original_line, title: titleOf(c.body), url: c.html_url, foundAt: c.created_at });
    }
    if (comments.length < 100) break;
  }
  found.reverse();
  for (const row of found) recordOutcome(row, cwd, { homeDir, env });
  return { misses: [...known, ...found], passed: passed.size, error };
}
