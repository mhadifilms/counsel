/** Where Counsel keeps things, and safe ways to read and write them. */
import { createHash, randomUUID } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const LOG_LIMIT = 5 * 1024 * 1024;

export const configDir = (homeDir = homedir()) => join(homeDir, '.config', 'counsel');
export const cacheDir = (homeDir = homedir()) => join(homeDir, '.cache', 'counsel');
/** Permanent, and inside the folder agents may not edit. */
export const recordPath = (homeDir) => join(configDir(homeDir), 'record.jsonl');
/** One short row per model call, for `counsel stats`. */
export const logPath = (homeDir) => join(cacheDir(homeDir), 'calls.jsonl');

export const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

export function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

/** Rows of a file with one JSON object per line. A damaged or cut-off line is skipped. */
export function parseRows(text) {
  return text.split('\n').flatMap((line) => {
    try {
      return line ? [JSON.parse(line)] : [];
    } catch {
      return [];
    }
  });
}

export function writeJson(file, data, mode = 0o600) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${randomUUID()}`;
  writeFileSync(temporary, `${JSON.stringify(data, null, 2)}\n`, { mode });
  renameSync(temporary, file);
}

/** Runs `change` while no other hook process holds the same lock. */
export function withLock(file, change, timeoutMs = 3000) {
  const lock = `${file}.lock`;
  mkdirSync(dirname(lock), { recursive: true });
  const token = randomUUID();
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      writeFileSync(lock, token, { flag: 'wx' });
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      // Every holder is done within milliseconds, so an old lock belongs to a process that died.
      const age = Date.now() - (statSync(lock, { throwIfNoEntry: false })?.mtimeMs ?? Date.now());
      if (age > 10_000) {
        try {
          unlinkSync(lock);
        } catch {
          // Another process was first.
        }
      } else if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${lock}`);
      else Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
  try {
    return change();
  } finally {
    try {
      if (readFileSync(lock, 'utf8') === token) unlinkSync(lock);
    } catch {
      // Already gone.
    }
  }
}

function append(file, row) {
  try {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    appendFileSync(file, `${JSON.stringify({ ts: new Date().toISOString(), ...row })}\n`, { mode: 0o600 });
    return true;
  } catch {
    return false; // A failed note must never break a hook.
  }
}

export const addToRecord = (row, homeDir) => append(recordPath(homeDir), row);

export function logCall(row, homeDir) {
  const file = logPath(homeDir);
  try {
    if (statSync(file, { throwIfNoEntry: false })?.size > LOG_LIMIT) renameSync(file, `${file}.old`);
  } catch {
    // Another hook rotated it first.
  }
  return append(file, row);
}

/** The checkout a folder is in, or null. Starts no process, so a hook stays fast. */
export function repoRootOf(folder) {
  for (let dir = folder && resolve(folder); dir; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return dir;
    if (dir === dirname(dir)) break;
  }
  return null;
}

/** The Git folder of a checkout. In a linked worktree `.git` is a file that names it. */
export function gitDirOf(root) {
  if (!root) return null;
  const path = join(root, '.git');
  if (statSync(path, { throwIfNoEntry: false })?.isDirectory()) return path;
  try {
    return resolve(root, /^gitdir:\s*(.+)$/m.exec(readFileSync(path, 'utf8'))[1].trim());
  } catch {
    return null;
  }
}
