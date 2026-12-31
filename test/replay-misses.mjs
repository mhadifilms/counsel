/**
 * Reviews every recorded miss again with the current instructions, to see whether a
 * change to them catches more. Run it before and after the change and compare.
 *   node test/replay-misses.mjs <repo> [--limit 10] [--verifier claude]
 * Each review is a real one and costs the same. Prints the known bug above the new findings.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { buildDiffContextGraph, git, resolveDefaultBaseRef } from '../src/discover.mjs';
import { collectMisses, knownMisses } from '../src/misses.mjs';
import { resolveCommonDir } from '../src/record.mjs';
import { runScopedVerifier } from '../src/verifier.mjs';

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { limit: { type: 'string', default: '10' }, verifier: { type: 'string', default: 'auto' } },
});
const repo = resolve(positionals[0] || '.');
const { error } = await collectMisses(repo, { fromStart: true });
if (error) console.error(error);
const byCommit = Map.groupBy(knownMisses(repo), (m) => m.commit);
// The commits with the newest finds. Misses are sorted, so the last one of each commit is its newest.
const queue = [...byCommit].sort(([, a], [, b]) => (a.at(-1).foundAt < b.at(-1).foundAt ? -1 : 1)).slice(-Number(values.limit));

/** Where the branch started, also when it has been merged since. */
function baseOf(sha) {
  const main = resolveDefaultBaseRef(repo);
  const merge = git(repo, ['rev-list', '--ancestry-path', '--merges', `${sha}..${main}`]).trim().split('\n').at(-1);
  return git(repo, ['merge-base', merge ? `${merge}^1` : main, sha]).trim();
}

async function worker() {
  for (let next; (next = queue.shift()); ) {
    const [sha, known] = next;
    const folder = mkdtempSync(join(resolveCommonDir(repo), 'counsel-replay-'));
    try {
      git(repo, ['-c', 'core.hooksPath=/dev/null', 'worktree', 'add', '--detach', join(folder, 'tree'), sha]);
      const root = join(folder, 'tree');
      const diffText = git(root, ['diff', '--no-ext-diff', baseOf(sha), sha]);
      if (!diffText.trim()) throw new Error('where its branch started is not known any more');
      const contextGraph = buildDiffContextGraph({ repoRoot: root, diffText });
      const goal = git(root, ['log', '--format=%s', `${baseOf(sha)}..${sha}`]);
      const review = await runScopedVerifier({ repoRoot: root, goal, contextGraph, diff: contextGraph.cleanDiff, prePr: true, backend: values.verifier });
      console.log([
        `\n${sha.slice(0, 8)} ${review.verdict || review.error}`,
        ...known.map((m) => `  missed: ${m.file}:${m.line} ${m.title}`),
        ...(review.findings || []).map((f) => `  found (${f.severity}): ${f.file}:${f.line} ${f.title}`),
      ].join('\n'));
    } catch (err) {
      console.log(`\n${sha.slice(0, 8)} could not be reviewed: ${err.message}`);
    } finally {
      git(repo, ['worktree', 'remove', '--force', join(folder, 'tree')], { allowFail: true });
      rmSync(folder, { recursive: true, force: true });
    }
  }
}
await Promise.all([worker(), worker(), worker()]);
