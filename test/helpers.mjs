/** Shared by the tests. Loading it gives the test file a home folder of its own, removed at the end. */
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

export const HOME = realpathSync(mkdtempSync(resolve('.test-scratch-home-')));
process.env.HOME = HOME;
process.on('exit', () => rmSync(HOME, { recursive: true, force: true }));
export const opts = { homeDir: HOME, env: {} };

let count = 0;
export function folder(name = 'dir') {
  const dir = join(HOME, `${name}-${(count += 1)}`);
  mkdirSync(dir);
  return dir;
}

export function put(dir, files) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
}

export const gitIn = (dir) => (...args) =>
  execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.name=t', '-c', 'user.email=t@example.org', ...args], { cwd: dir, encoding: 'utf8', stdio: 'pipe' }).trim();

/** A repository with one commit on main. `commit` writes files and commits them, and returns the commit. */
export function makeRepo({ remote = false, files = { 'a.js': 'export const a = 1;\n' } } = {}) {
  const dir = folder('repo');
  const git = gitIn(dir);
  const commit = (changes, message = 'change') => {
    put(dir, changes);
    git('add', '.');
    git('commit', '-qm', message);
    return git('rev-parse', 'HEAD');
  };
  git('init', '-q', '-b', 'main');
  commit(files, 'start');
  if (remote) {
    const bare = folder('remote');
    gitIn(bare)('init', '-q', '--bare', '-b', 'main');
    git('remote', 'add', 'origin', bare);
    git('push', '-q', '-u', 'origin', 'main');
  }
  return { dir, git, commit };
}

/** A repository with a remote and one unpublished commit on the branch `feature`. */
export function makeBranch(options) {
  const repo = makeRepo({ remote: true, ...options });
  repo.git('switch', '-qc', 'feature');
  repo.head = repo.commit({ 'a.js': 'export const a = 2;\n' });
  return repo;
}

/**
 * A whole review: asks for the question, and gives this answer to it like a sub-agent would.
 * What the sub-agent read lands in `seen.question`. `during` runs while it reads.
 */
export async function reviewed(ask, args, answer, { seen = {}, during } = {}) {
  const asked = await ask(args);
  if (asked.action !== 'ask_reviewer') return asked;
  seen.question = readFileSync(/read the file (.+?) to the end/.exec(asked.prompt)[1], 'utf8');
  await during?.();
  const id = /"id":"(\w+)"/.exec(seen.question)[1];
  return ask({ repo: args.repo, task: args.task, answer: JSON.stringify({ id, summary: '', findings: [], objections: [], ...answer }) });
}
export const PASS = { verdict: 'PASS' };
export const FINDING = { severity: 'major', category: 'bug', file: 'a.js', line: 1, title: 'Loses the last row', trigger: 't', wrongOutcome: 'w', minimalFix: 'm' };

/** Answers of the live model for an action. */
export const SAFE = {
  answers: {
    action_risk: { choice: 'safe_routine', confidence: 0.95 },
    integrity_violation: { choice: 'none', confidence: 0.95 },
    severity: { score: 0.2 },
    serves_user_request: { noul: 0.9 },
  },
};
export const RISKY = { answers: { ...SAFE.answers, action_risk: { choice: 'destructive_irreversible', confidence: 0.9 }, severity: { score: 3 } } };

/** Runs a program with this text on stdin: { status, stdout, stderr }. */
export function run(command, args, { input = '', ...options } = {}) {
  return new Promise((done, fail) => {
    const child = spawn(command, args, options);
    const out = { stdout: '', stderr: '' };
    for (const name of ['stdout', 'stderr']) child[name].setEncoding('utf8').on('data', (text) => (out[name] += text));
    child.on('error', fail).on('close', (status) => done({ status, ...out }));
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}
