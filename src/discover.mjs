/**
 * Repo-agnostic codebase intelligence ($0.00, local git/ripgrep/fs):
 *
 *  1. Reuse-First Radar (Ponytail v2):
 *     Scans ANY Git repository for existing functions, classes, services, jobs,
 *     commands, or utilities that overlap a proposed idea or newly added code.
 *
 *  2. Lightweight Diff Context Graph (Greptile/Claude-style cross-file context):
 *     - Extracts modified/added symbols from a unified diff.
 *     - Finds callers of modified symbols in untouched files (batched into 1 grep!).
 *     - Detects "Sibling Registries": untouched files that list 2+ structurally
 *       related neighbors (shared prefix/suffix, e.g. `*AttachmentOfRecord` or
 *       `STATUS_*`) of a newly added identifier, without yet listing the new one!
 *
 *  3. Auto-discovered Repo Convention Docs:
 *     Loads root AGENTS.md / CLAUDE.md / CONTRIBUTING.md and nearest MODULE.md
 *     or README.md files for touched directories — zero repo-specific hardcoding.
 *
 * Works both on the live working tree AND at any historical Git commit (`ref`),
 * enabling fast, exact replay benchmarks on past PRs.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, extname, join } from 'node:path';

const CODE_EXTENSIONS = new Set([
  '.ts', '.tsx', '.mts', '.cts',
  '.js', '.jsx', '.mjs', '.cjs',
  '.py', '.go', '.rs', '.java', '.kt', '.rb', '.php', '.cs', '.swift',
  '.prisma', '.sql', '.graphql', '.gql',
]);

const GENERATED_OR_NOISE_RE =
  /(^|\/)(pnpm-lock\.yaml|package-lock\.json|yarn\.lock|uv\.lock|Cargo\.lock|go\.sum|.*\.snap|.*\/generated\/.*|openapi(\.[^/]+)?\.json|dist\/.*|build\/.*)$/i;

const TEST_FILE_RE =
  /(\.(test|spec)\.[^.]+$|(^|\/)(__tests__|tests?|fixtures?|mocks?)\/)/i;

const SCHEMA_OR_ENUM_RE = /(\.prisma|\.sql|\.graphql|\.gql|enum|schema|types|constants|registry|links|actions|events)/i;

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'when', 'where',
  'have', 'will', 'should', 'must', 'does', 'not', 'only', 'also', 'more', 'each',
  'all', 'any', 'new', 'add', 'use', 'using', 'used', 'make', 'get', 'set', 'run',
  'return', 'const', 'let', 'var', 'function', 'async', 'await', 'class', 'export',
  'import', 'default', 'public', 'private', 'protected', 'readonly', 'static',
  'type', 'interface', 'enum', 'struct', 'impl', 'def', 'self', 'none', 'true',
  'false', 'null', 'undefined', 'string', 'number', 'boolean', 'void', 'object',
  'array', 'list', 'dict', 'data', 'value', 'item', 'items', 'result', 'error',
  'index', 'src', 'lib', 'app', 'apps', 'packages', 'modules', 'common', 'utils',
  'helper', 'helpers', 'service', 'controller', 'handler', 'manager', 'client',
  'file', 'files', 'path', 'name', 'code', 'test', 'tests', 'spec', 'check',
  'update', 'create', 'delete', 'remove', 'read', 'write', 'load', 'save',
]);

const DECL_PATTERNS = [
  /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_][\w]{2,})\s*\(/,
  /^\s*(?:export\s+)?(?:abstract\s+)?class\s+([A-Za-z_][\w]{2,})\b/,
  /^\s*(?:export\s+)?const\s+([A-Za-z_][\w]{2,})\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>/,
  /^\s*(?:public|private|protected|async|static|\s)*([a-zA-Z_][\w]{3,})\s*\([^()]{0,120}\)\s*(?::\s*[^{;]+)?\{/,
  /^\s*(?:async\s+)?def\s+([A-Za-z_][\w]{2,})\s*\(/,
  /^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_][\w]{2,})\s*\(/,
  /^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][\w]{2,})\b/,
  /^\s*model\s+([A-Za-z_][\w]{2,})\s*\{/,
];

const NON_SYMBOL_KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'constructor', 'return', 'else',
  'describe', 'it', 'test', 'expect', 'beforeEach', 'afterEach', 'import', 'export',
  'from', 'const', 'let', 'var', 'function', 'class', 'interface', 'type', 'enum',
  'providers', 'exports', 'imports', 'controllers', 'useEffect', 'useCallback',
  'useMemo', 'useState', 'useRef', 'useEffectEvent',
]);

let hasRgCache = null;
function hasRg() {
  if (hasRgCache === null) {
    hasRgCache = spawnSync(process.platform === 'win32' ? 'where' : 'which', ['rg'], { stdio: 'ignore' }).status === 0;
  }
  return hasRgCache;
}

export function git(
  repoRoot,
  args,
  { allowFail = false, maxBuffer = 32 * 1024 * 1024, timeoutMs = undefined, env = undefined } = {},
) {
  try {
    // Without this, Git writes a name like "é.js" as escaped bytes that match no file.
    return execFileSync('git', ['-c', 'core.quotePath=false', ...args], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer,
      ...(Number.isFinite(timeoutMs) && timeoutMs > 0 ? { timeout: timeoutMs } : {}),
      ...(env ? { env } : {}),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    if (allowFail) return '';
    const detail = (err?.stderr || err?.message || String(err)).trim();
    throw new Error(`git ${args.slice(0, 3).join(' ')} failed: ${detail}`);
  }
}

export function tokenize(text) {
  if (!text) return [];
  const expanded = String(text)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase();
  return expanded
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 3 && !STOP_WORDS.has(t));
}

function uniqueTokens(text) {
  return [...new Set(tokenize(text))];
}

function listTrackedFiles(repoRoot, ref = null) {
  const args = ref ? ['ls-tree', '-r', '--name-only', ref] : ['ls-files'];
  return git(repoRoot, args, { allowFail: true })
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
}

function readRepoFile(repoRoot, relPath, ref = null) {
  if (ref) {
    return git(repoRoot, ['show', `${ref}:${relPath}`], { allowFail: true });
  }
  const full = join(repoRoot, relPath);
  if (!existsSync(full)) return '';
  try {
    return readFileSync(full, 'utf8');
  } catch {
    return '';
  }
}

/**
 * Single batched grep across all terms at once (40x faster than per-symbol grep!).
 * Uses `rg` on live working trees when installed, and batched `git grep -F -e ...` on historical refs.
 */
function batchedGrep({ repoRoot, terms, ref = null, wordMatch = true, filesOnly = false, ignoreCase = false }) {
  const unique = [...new Set(terms.filter((t) => t && t.length >= 3))];
  if (unique.length === 0) return [];

  let out = '';
  if (!ref && hasRg()) {
    const args = ['--no-heading', '--color', 'never', '-F'];
    if (ignoreCase) args.push('-i');
    if (wordMatch) args.push('-w');
    if (filesOnly) args.push('-l');
    else args.push('-n');
    for (const t of unique) args.push('-e', t);
    try {
      out = execFileSync('rg', args, {
        cwd: repoRoot,
        encoding: 'utf8',
        maxBuffer: 24 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      out = err?.stdout || '';
    }
  } else {
    const args = ['grep', '-F'];
    if (ignoreCase) args.push('-i');
    if (wordMatch) args.push('-w');
    if (filesOnly) args.push('-l');
    else args.push('-n');
    for (const t of unique) args.push('-e', t);
    if (ref) args.push(ref);
    out = git(repoRoot, args, { allowFail: true });
  }

  return out.split('\n').filter(Boolean);
}

/**
 * Ponytail v2 Reuse-First Radar.
 */
export function findReuseCandidates({
  repoRoot,
  query,
  ref = null,
  excludeFiles = [],
  maxResults = 8,
}) {
  const queryTokens = uniqueTokens(query);
  if (queryTokens.length === 0) return [];
  const querySet = new Set(queryTokens);
  const excludeSet = new Set(excludeFiles);

  const tracked = listTrackedFiles(repoRoot, ref).filter(
    (p) =>
      !excludeSet.has(p) &&
      !GENERATED_OR_NOISE_RE.test(p) &&
      !TEST_FILE_RE.test(p) &&
      CODE_EXTENSIONS.has(extname(p).toLowerCase()),
  );

  // Stage A: Path + basename token scoring (0 disk reads)
  const candidateFiles = new Map();
  for (const p of tracked) {
    const baseTokens = uniqueTokens(basename(p, extname(p)));
    const pathTokens = uniqueTokens(p);
    let baseHits = 0;
    for (const t of baseTokens) if (querySet.has(t)) baseHits += 1;
    let pathHits = 0;
    for (const t of pathTokens) if (querySet.has(t)) pathHits += 1;
    if (pathHits > 0) {
      const score = baseHits * 3.5 + (pathHits - baseHits) * 1.5;
      candidateFiles.set(p, score);
    }
  }

  // Stage B: Single batched grep for top 4 most distinctive query tokens
  const searchTerms = [...queryTokens].sort((a, b) => b.length - a.length).slice(0, 4);
  const grepLines = batchedGrep({ repoRoot, terms: searchTerms, ref, wordMatch: false, filesOnly: true, ignoreCase: true });
  for (const raw of grepLines) {
    const clean = ref ? raw.replace(/^[^:]+:/, '').trim() : raw.trim();
    if (!clean || excludeSet.has(clean) || GENERATED_OR_NOISE_RE.test(clean) || TEST_FILE_RE.test(clean)) continue;
    if (!CODE_EXTENSIONS.has(extname(clean).toLowerCase())) continue;
    candidateFiles.set(clean, (candidateFiles.get(clean) || 0) + 2.0);
  }

  const topFiles = [...candidateFiles.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 28)
    .map(([p, baseScore]) => ({ path: p, baseScore }));

  // Stage C: Extract declarations inside top candidate files
  const results = [];
  for (const { path: relPath, baseScore } of topFiles) {
    const content = readRepoFile(repoRoot, relPath, ref);
    if (!content || content.length > 250_000) continue;
    const lines = content.split('\n');
    const matchedSymbols = [];

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const re of DECL_PATTERNS) {
        const m = re.exec(line);
        if (!m) continue;
        const name = m[1];
        if (!name || NON_SYMBOL_KEYWORDS.has(name)) break;
        const symTokens = uniqueTokens(name);
        const overlap = symTokens.filter((t) => querySet.has(t));
        if (overlap.length > 0) {
          matchedSymbols.push({
            name,
            line: i + 1,
            signature: line.trim().slice(0, 140),
            score: overlap.length * 3 + (overlap.length / Math.max(1, symTokens.length)) * 2,
          });
        }
        break;
      }
    }

    matchedSymbols.sort((a, b) => b.score - a.score);
    const bestSymScore = matchedSymbols[0]?.score ?? 0;
    const totalScore = Number((baseScore + bestSymScore).toFixed(2));
    if (totalScore >= 4.0) {
      results.push({
        path: relPath,
        score: totalScore,
        symbols: matchedSymbols.slice(0, 3).map(({ name, line, signature }) => ({ name, line, signature })),
        preview: lines.slice(0, 12).join('\n').slice(0, 360),
      });
    }
  }

  return results.sort((a, b) => b.score - a.score).slice(0, maxResults);
}

/**
 * Checks whether two identifiers share a meaningful structural naming family
 * (shared prefix >= 5 chars or shared suffix >= 6 chars, like `*AttachmentOfRecord`
 * or `ORDER_STATUS_*`), eliminating generic keyword noise.
 */
function shareNamingFamily(a, b) {
  if (!a || !b || a === b) return false;
  if (a.length < 10 || b.length < 10) return false;
  let pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre += 1;
  if (pre >= 5) return true;
  let suf = 0;
  while (suf < a.length && suf < b.length && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf += 1;
  return suf >= 6;
}

export function parseUnifiedDiff(diffText) {
  const fileSections = [];
  let current = null;
  let inHunk = false;

  for (const line of diffText.split('\n')) {
    if (line.startsWith('diff --git ')) {
      if (current) fileSections.push(current);
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      const path = m ? m[2] : line.slice(11).trim();
      current = {
        path,
        isNoise: GENERATED_OR_NOISE_RE.test(path),
        isTest: TEST_FILE_RE.test(path),
        addedLines: [],
        removedLines: [],
        hunks: [],
        rawLines: [line],
      };
      inHunk = false;
      continue;
    }
    if (!current) continue;
    current.rawLines.push(line);
    if (line.startsWith('@@ ')) {
      inHunk = true;
      current.hunks.push({ header: line, lines: [] });
      continue;
    }
    if (!inHunk) continue;
    current.hunks[current.hunks.length - 1]?.lines.push(line);
    if (line.startsWith('+') && !line.startsWith('+++')) {
      current.addedLines.push(line.slice(1));
    } else if (line.startsWith('-') && !line.startsWith('---')) {
      current.removedLines.push(line.slice(1));
    }
  }
  if (current) fileSections.push(current);

  const addedSymbols = new Set();
  const modifiedSymbols = new Set();
  const neighborGroups = [];

  for (const sec of fileSections) {
    if (sec.isNoise || sec.isTest) continue;
    const priority = SCHEMA_OR_ENUM_RE.test(sec.path) ? 2 : 1;

    for (const h of sec.hunks) {
      const ctxMatch = /@@[^@]+@@\s*(.+)$/.exec(h.header);
      if (ctxMatch) {
        for (const re of DECL_PATTERNS) {
          const m = re.exec(ctxMatch[1]);
          if (m && !NON_SYMBOL_KEYWORDS.has(m[1])) modifiedSymbols.add(m[1]);
        }
      }

      const hLines = h.lines;
      for (let i = 0; i < hLines.length; i += 1) {
        const l = hLines[i];
        if (!l.startsWith('+')) continue;
        const body = l.slice(1);
        for (const re of DECL_PATTERNS) {
          const m = re.exec(body);
          if (m && !NON_SYMBOL_KEYWORDS.has(m[1])) addedSymbols.add(m[1]);
        }

        // Look for newly added high-specificity identifiers with >=2 structurally related neighbors
        const identMatch = /^\s*(?:readonly\s+)?(?:case\s+)?['"]?([a-zA-Z_][a-zA-Z0-9_]{9,})['"]?\b/.exec(body);
        if (!identMatch || NON_SYMBOL_KEYWORDS.has(identMatch[1])) continue;
        const addedIdent = identMatch[1];

        const neighbors = new Set();
        for (let j = Math.max(0, i - 8); j <= Math.min(hLines.length - 1, i + 8); j += 1) {
          if (!hLines[j].startsWith(' ')) continue;
          const nm = /^\s*(?:readonly\s+)?(?:case\s+)?['"]?([a-zA-Z_][a-zA-Z0-9_]{9,})['"]?\b/.exec(hLines[j].slice(1));
          if (nm && !NON_SYMBOL_KEYWORDS.has(nm[1]) && shareNamingFamily(addedIdent, nm[1])) {
            neighbors.add(nm[1]);
          }
        }
        if (neighbors.size >= 2) {
          neighborGroups.push({
            priority,
            file: sec.path,
            addedIdent,
            neighbors: [...neighbors].slice(0, 6),
          });
        }
      }
    }

    for (const line of sec.removedLines) {
      for (const re of DECL_PATTERNS) {
        const m = re.exec(line);
        if (m && !NON_SYMBOL_KEYWORDS.has(m[1])) modifiedSymbols.add(m[1]);
      }
    }
  }

  // Prioritize schema/enum/registry files first
  neighborGroups.sort((a, b) => b.priority - a.priority);

  return {
    fileSections,
    sourceFiles: fileSections.filter((s) => !s.isNoise).map((s) => s.path),
    noiseFiles: fileSections.filter((s) => s.isNoise).map((s) => s.path),
    addedSymbols: [...addedSymbols],
    modifiedSymbols: [...modifiedSymbols],
    neighborGroups,
  };
}

/**
 * Builds the repo-agnostic Cross-File Context Graph in 1-2 batched grep passes!
 */
export function buildDiffContextGraph({ repoRoot, diffText, ref = null }) {
  const parsed = parseUnifiedDiff(diffText);
  const changedSet = new Set(parsed.fileSections.map((s) => s.path));

  // Deduplicate neighbor groups (keep up to 10 high-priority groups)
  const dedupedGroups = [];
  const seenGroup = new Set();
  for (const g of parsed.neighborGroups) {
    const key = `${g.file}:${g.addedIdent}`;
    if (seenGroup.has(key)) continue;
    seenGroup.add(key);
    dedupedGroups.push(g);
    if (dedupedGroups.length >= 10) break;
  }

  // Collect ALL symbols we want to locate across the repo in ONE single batched grep!
  const targetModified = parsed.modifiedSymbols.filter((s) => s.length >= 5).slice(0, 10);
  const targetNeighbors = [...new Set(dedupedGroups.flatMap((g) => g.neighbors))];
  const allTerms = [...new Set([...targetModified, ...targetNeighbors])];

  const matchByTerm = new Map(); // term -> [{ path, line, snippet }]
  if (allTerms.length > 0) {
    const lines = batchedGrep({ repoRoot, terms: allTerms, ref, wordMatch: true, filesOnly: false });
    for (const rawLine of lines) {
      const m = ref
        ? /^[^:]+:([^:]+):(\d+):(.*)$/.exec(rawLine)
        : /^([^:]+):(\d+):(.*)$/.exec(rawLine);
      if (!m) continue;
      const [, path, lineNo, text] = m;
      if (changedSet.has(path) || GENERATED_OR_NOISE_RE.test(path) || TEST_FILE_RE.test(path)) continue;
      if (!CODE_EXTENSIONS.has(extname(path).toLowerCase())) continue;

      for (const term of allTerms) {
        if (!text.includes(term)) continue;
        const arr = matchByTerm.get(term) || [];
        if (arr.length < 15) {
          arr.push({ path, line: Number(lineNo), snippet: text.trim().slice(0, 160) });
          matchByTerm.set(term, arr);
        }
      }
    }
  }

  // 1. Callers of modified symbols
  const callers = [];
  for (const sym of targetModified) {
    const rawHits = matchByTerm.get(sym) || [];
    const seen = new Set();
    const locations = [];
    for (const h of rawHits) {
      if (seen.has(h.path)) continue;
      seen.add(h.path);
      locations.push(h);
      if (locations.length >= 4) break;
    }
    if (locations.length > 0) callers.push({ symbol: sym, locations });
  }

  // 2. Sibling Registry Detector (exact structural matches!)
  const siblingRegistries = [];
  const seenRegistry = new Set();
  for (const group of dedupedGroups) {
    const fileHits = new Map(); // path -> { matchedNeighbors: Set, lines: [] }
    for (const neighbor of group.neighbors) {
      for (const h of matchByTerm.get(neighbor) || []) {
        const entry = fileHits.get(h.path) || { matchedNeighbors: new Set(), lines: [] };
        entry.matchedNeighbors.add(neighbor);
        entry.lines.push(h.line);
        fileHits.set(h.path, entry);
      }
    }

    for (const [path, info] of fileHits.entries()) {
      if (info.matchedNeighbors.size < 2) continue;
      const content = readRepoFile(repoRoot, path, ref);
      if (!content || content.includes(group.addedIdent)) continue;
      const key = `${path}:${group.addedIdent}`;
      if (seenRegistry.has(key)) continue;
      seenRegistry.add(key);

      const contentLines = content.split('\n');
      const minLine = Math.max(1, Math.min(...info.lines) - 3);
      const maxLine = Math.min(contentLines.length, Math.max(...info.lines) + 5);
      const excerpt = contentLines
        .slice(minLine - 1, maxLine)
        .map((l, idx) => `${minLine + idx}: ${l}`)
        .join('\n')
        .slice(0, 800);

      siblingRegistries.push({
        path,
        sourceFile: group.file,
        addedIdentifier: group.addedIdent,
        presentSiblings: [...info.matchedNeighbors],
        lineRange: `${minLine}-${maxLine}`,
        excerpt,
      });
      if (siblingRegistries.length >= 6) break;
    }
    if (siblingRegistries.length >= 6) break;
  }

  // 3. Reuse candidates for newly added symbols
  const reuseQuery = [
    ...parsed.addedSymbols.slice(0, 10),
    ...parsed.sourceFiles.filter((p) => !TEST_FILE_RE.test(p)).slice(0, 6),
  ].join(' ');
  const reuseCandidates = reuseQuery.trim()
    ? findReuseCandidates({
        repoRoot,
        query: reuseQuery,
        ref,
        excludeFiles: [...changedSet],
        maxResults: 6,
      })
    : [];

  // 4. Auto-discover repo convention docs
  const repoDocs = discoverRepoDocs(repoRoot, parsed.sourceFiles, ref);

  // 5. Clean source-only diff
  const cleanDiff = parsed.fileSections
    .filter((s) => !s.isNoise)
    .map((s) => s.rawLines.join('\n'))
    .join('\n');

  return {
    sourceFiles: parsed.sourceFiles,
    noiseFiles: parsed.noiseFiles,
    addedSymbols: parsed.addedSymbols.slice(0, 20),
    modifiedSymbols: parsed.modifiedSymbols.slice(0, 20),
    callers,
    siblingRegistries,
    reuseCandidates,
    repoDocs,
    cleanDiff,
  };
}

export function discoverRepoDocs(repoRoot, files = [], ref = null, { maxRootChars = 3500, maxModuleChars = 2000, maxDocs = 5 } = {}) {
  const docs = [];
  const seen = new Set();

  for (const rootName of ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md']) {
    const content = readRepoFile(repoRoot, rootName, ref);
    if (content && !seen.has(rootName)) {
      seen.add(rootName);
      docs.push({ path: rootName, excerpt: content.slice(0, maxRootChars) });
      break;
    }
  }

  for (const rel of files) {
    let dir = dirname(rel);
    while (dir && dir !== '.') {
      for (const name of ['MODULE.md', 'README.md']) {
        const candidate = `${dir}/${name}`;
        if (seen.has(candidate)) continue;
        const content = readRepoFile(repoRoot, candidate, ref);
        if (content) {
          seen.add(candidate);
          docs.push({ path: candidate, excerpt: content.slice(0, maxModuleChars) });
          break;
        }
      }
      if (docs.length >= maxDocs) break;
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    if (docs.length >= maxDocs) break;
  }

  return docs;
}

export function resolveDefaultBaseRef(repoRoot) {
  const originHead = git(repoRoot, ['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD'], {
    allowFail: true,
  }).trim();
  const candidates = [originHead, 'origin/main', 'origin/master', 'main', 'master'].filter(Boolean);
  for (const ref of candidates) {
    const sha = git(repoRoot, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`], {
      allowFail: true,
    }).trim();
    if (sha) return ref;
  }
  return null;
}

export function isNoisePath(relPath) {
  return GENERATED_OR_NOISE_RE.test(relPath);
}

export function collectGitDiff(repoRoot, { mode = 'working', base = null, range = null, includeUntracked = false } = {}) {
  const root = git(repoRoot, ['rev-parse', '--show-toplevel']).trim();
  let label = '';
  let diffText = '';
  let refForContext = null;

  if (range) {
    label = range;
    const m = /\.\.\.?(.+)$/.exec(range);
    refForContext = m ? m[1].trim() : null;
    diffText = git(root, ['diff', '--no-ext-diff', '--no-textconv', '--no-color', range, '--']);
  } else if (base) {
    const baseSha = git(root, ['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`]).trim();
    const mergeBase = git(root, ['merge-base', baseSha, 'HEAD']).trim();
    label = `${base}...HEAD`;
    refForContext = 'HEAD';
    diffText = git(root, ['diff', '--no-ext-diff', '--no-textconv', '--no-color', mergeBase, 'HEAD', '--']);
  } else if (mode === 'staged') {
    label = 'staged';
    diffText = git(root, ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--no-color', '--']);
  } else {
    label = 'working-tree';
    diffText = git(root, ['diff', '--no-ext-diff', '--no-textconv', '--no-color', 'HEAD', '--']);
  }

  const untrackedFiles =
    !range && !base && mode === 'working'
      ? git(root, ['ls-files', '--others', '--exclude-standard'], { allowFail: true })
          .split('\n')
          .map((s) => s.trim())
          .filter((p) => p && !GENERATED_OR_NOISE_RE.test(p))
      : [];

  if (includeUntracked && untrackedFiles.length > 0) {
    for (const rel of untrackedFiles.slice(0, 10)) {
      const body = readRepoFile(root, rel, null);
      if (!body || body.length > 40_000) continue;
      const lines = body.split('\n');
      diffText += `\ndiff --git a/${rel} b/${rel}\nnew file mode 100644\n--- /dev/null\n+++ b/${rel}\n@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join('\n')}\n`;
    }
  }

  return {
    repoRoot: root,
    label,
    refForContext,
    diffText,
    untrackedFiles,
  };
}
