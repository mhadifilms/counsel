/**
 * Turns Counsel on and off for Claude Code, Codex and Antigravity, in every
 * account on this computer. Hooks and rules that are not Counsel's stay as they are.
 */
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmdirSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { configDir, readJson, writeJson } from './store.mjs';

const BIN = fileURLToPath(new URL('../bin', import.meta.url));

const RULE_START = '<!-- counsel:start -->';
const RULE_END = '<!-- counsel:end -->';
export const RULE = `${RULE_START}
## Counsel

- **Before a change that is more than a small fix:** call \`counsel_discover\` and \`counsel_debate\` with \`repo\` (absolute path), \`task\` (the branch name), \`goal\` (the owner's own words) and \`proposal\` (your concrete plan). Answer the objections until \`action\` is "agreed".
- **Before you open the pull request for such a change:** commit, then call \`counsel_diff\` with the same \`repo\` and \`task\`, once. Fix what is real. Call it again only after a serious finding. No push or pull request is held back for it.
- **Both answer "ask_reviewer" first:** give the \`prompt\` to one sub-agent of yours that has seen nothing of the chat, then pass its reply back as \`answer\`. Counsel starts no model itself.
- **When Counsel stops or flags something:** fix the cause or tell the owner. Never go around it with another tool or a script.
${RULE_END}`;

const SHELL_AND_EDITS = '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*';
const CLAUDE_TOOLS = 'Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*';

/** Codex trusts a hook by its exact command, so these strings must not change without a reason. */
function hooksFor(client, bin) {
  const entry = (event, timeout, { matcher, ...more } = {}) => {
    // Only these two events can be answered without Node.
    const quick = client === 'claude' && /^P(?:re|ost)ToolUse$/.test(event) && process.platform !== 'win32';
    const command = `${quick ? 'sh' : 'node'} "${join(bin, `counsel-hook.${quick ? 'sh' : 'mjs'}`)}" --event ${event} --client ${client}`;
    return { ...(matcher && { matcher }), hooks: [{ type: 'command', command, timeout, ...more }] };
  };
  if (client === 'antigravity') {
    return { PreToolUse: entry('PreToolUse', 15, { matcher: 'run_command|edit_file|write_file|mcp_t3-code_tool_call|.*(pull_request_create|create_pull_request)' }) };
  }
  if (client === 'codex') {
    return {
      PreToolUse: entry('PreToolUse', 15, {
        matcher: `${SHELL_AND_EDITS}|(^|.*(__|\\.|_))(pull_request_create|create_pull_request)$|(^|.*(__|\\.))tool_call$`,
        statusMessage: 'Checking Counsel pre-push & Jev guardrails',
      }),
      UserPromptSubmit: entry('UserPromptSubmit', 5),
      PostToolUse: entry('PostToolUse', 5, { matcher: SHELL_AND_EDITS }),
      Stop: entry('Stop', 15),
    };
  }
  return {
    PreToolUse: entry('PreToolUse', 15, { matcher: CLAUDE_TOOLS }),
    UserPromptSubmit: entry('UserPromptSubmit', 5),
    PostToolUse: entry('PostToolUse', 5, { matcher: CLAUDE_TOOLS }),
    PostToolUseFailure: entry('PostToolUseFailure', 5, { matcher: CLAUDE_TOOLS }),
    Stop: entry('Stop', 15),
  };
}

const statOf = (path) => lstatSync(path, { throwIfNoEntry: false });

function foldersIn(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((name) => !name.startsWith('.')).map((name) => join(dir, name)).filter((path) => statSync(path, { throwIfNoEntry: false })?.isDirectory());
}

const antigravityProviders = (homeDir) =>
  ['.t3', '.local/share/t3/data', '.local/share/t3-nightly/data'].flatMap((root) => foldersIn(join(homeDir, root, 'userdata/providers/antigravity')));

/** Every file Counsel belongs in. `linkTo` means: share that file unless this account has its own. */
function places(homeDir) {
  const at = (...parts) => join(homeDir, ...parts);
  const found = [];
  const accounts = foldersIn(at('.codex-accounts'));
  if (existsSync(at('.codex')) || accounts.length > 0) {
    found.push({ client: 'codex', hooks: at('.codex/hooks.json') }, { rules: at('.codex/AGENTS.md') });
    for (const dir of accounts) found.push({ client: 'codex', hooks: join(dir, 'hooks.json'), linkTo: at('.codex/hooks.json') });
  }
  const claude = [at('.claude'), ...foldersIn(at('.claude-t3'))].filter(existsSync);
  for (const dir of claude) found.push({ client: 'claude', hooks: join(dir, 'settings.json') }, { rules: join(dir, 'CLAUDE.md') });
  if (existsSync(at('.gemini/config'))) {
    found.push({ client: 'antigravity', hooks: at('.gemini/config/hooks.json') }, { rules: at('.gemini/GEMINI.md') }, { rules: at('.gemini/config/GEMINI.md') });
    for (const dir of antigravityProviders(homeDir).map((p) => join(p, 'config')).filter(existsSync)) {
      found.push({ client: 'antigravity', hooks: join(dir, 'hooks.json'), linkTo: at('.gemini/config/hooks.json') });
      found.push({ rules: join(dir, 'GEMINI.md'), linkTo: at('.gemini/config/GEMINI.md') });
    }
  }
  return found;
}

const isOurs = (hook) => /counsel-hook\.mjs|[/\\]counsel-hook\.sh" --event |counsel\.mjs.* hook/.test(hook?.command || '');

/** The settings with Counsel's hooks taken out, and with `hooks` put in when given. */
function withHooks(config, client, hooks) {
  const next = { ...config };
  if (client === 'antigravity') {
    delete next['counsel-pre-push'];
    if (hooks) next['counsel-pre-push'] = { enabled: true, PreToolUse: [hooks.PreToolUse] };
    return next;
  }
  const kept = {};
  for (const [event, entries] of Object.entries(config.hooks || {})) {
    // The owner's own command may share an entry with an older Counsel command.
    const others = Array.isArray(entries)
      ? entries.flatMap((entry) => {
          if (!entry?.hooks?.some?.(isOurs)) return [entry];
          const rest = entry.hooks.filter((h) => !isOurs(h));
          return rest.length > 0 ? [{ ...entry, hooks: rest }] : [];
        })
      : entries;
    if (hooks?.[event] || others.length !== 0) kept[event] = others;
  }
  for (const [event, entry] of Object.entries(hooks || {})) kept[event] = [...(kept[event] || []), entry];
  if (Object.keys(kept).length > 0) next.hooks = kept;
  else delete next.hooks;
  return next;
}

function changeHooks(file, client, hooks) {
  const target = existsSync(file) ? realpathSync(file) : file;
  const before = existsSync(target) ? readFileSync(target, 'utf8') : null;
  if (before === null && !hooks) return;
  let config;
  try {
    config = JSON.parse(before?.trim() || '{}');
  } catch {
    throw new Error(`${file} is not valid JSON, so it was left as it is.`);
  }
  const next = withHooks(config, client, hooks);
  if (JSON.stringify(next) !== JSON.stringify(config)) writeJson(target, next, before === null ? 0o644 : statSync(target).mode & 0o777);
}

function changeRules(file, rule) {
  const before = existsSync(file) ? readFileSync(file, 'utf8') : '';
  const start = before.indexOf(RULE_START);
  const end = before.indexOf(RULE_END);
  const has = start >= 0 && end > start;
  if (!has && !rule) return;
  let next;
  if (has && rule) next = before.slice(0, start) + rule + before.slice(end + RULE_END.length);
  else if (has) next = [before.slice(0, start).trimEnd(), before.slice(end + RULE_END.length).trim()].filter(Boolean).join('\n\n');
  else next = [before.trimEnd(), rule].filter(Boolean).join('\n\n');
  if (next && !next.endsWith('\n')) next += '\n';
  if (next !== before) writeFileSync(file, next);
}

/** Older versions installed an /approve command and skill. Nothing needs approving any more. */
function removeApprove(homeDir) {
  const removed = [];
  const ours = (file) => /<!-- counsel:approve -->|^# `\/approve` — Counsel Manual Override/m.test(existsSync(file) ? readFileSync(file, 'utf8') : '');
  const at = (...parts) => join(homeDir, ...parts);
  const claude = [at('.claude'), ...foldersIn(at('.claude-t3'))];
  for (const file of claude.map((dir) => join(dir, 'commands/approve.md'))) {
    if (statOf(file)?.isFile() && ours(file)) removed.push(file);
  }
  const sources = [at('.config/toolbridge/shared/skills/approve'), at('.agents/skills/approve')].filter((dir) => statOf(dir)?.isDirectory() && ours(join(dir, 'SKILL.md')));
  const skillFolders = [at('.agents/skills'), at('.gemini/skills'), at('.gemini/config/skills'), at('.codex/skills'), ...[...claude, ...antigravityProviders(homeDir)].map((dir) => join(dir, 'skills'))];
  for (const link of skillFolders.map((dir) => join(dir, 'approve'))) {
    if (statOf(link)?.isSymbolicLink() && sources.includes(resolve(dirname(link), readlinkSync(link)))) removed.push(link);
  }
  removed.push(...sources.map((dir) => join(dir, 'SKILL.md')));
  // Two skill folders can be the same folder, reached through a link.
  for (const path of removed) if (statOf(path)) unlinkSync(path);
  for (const dir of sources) if (readdirSync(dir).length === 0) rmdirSync(dir);
  return removed;
}

function eachPlace(homeDir, change) {
  const files = [];
  const problems = [];
  for (const place of places(homeDir)) {
    try {
      if (change(place) !== false) files.push(place.hooks || place.rules);
    } catch (err) {
      problems.push(err.message);
    }
  }
  return { files, problems };
}

export function install({ homeDir = homedir(), bin = BIN, env = process.env } = {}) {
  const { files, problems } = eachPlace(homeDir, ({ client, hooks, rules, linkTo }) => {
    const file = hooks || rules;
    if (linkTo && !existsSync(file)) {
      if (statOf(file)) unlinkSync(file); // a link to nothing
      symlinkSync(linkTo, file);
      return;
    }
    mkdirSync(dirname(file), { recursive: true });
    if (hooks) changeHooks(hooks, client, hooksFor(client, bin));
    else changeRules(rules, RULE);
  });
  const notices = [];
  if (!existsSync(join(configDir(homeDir), 'typesafe.key')) && !env.TYPESAFE_AI_API_KEY && !env.TYPESAFE_API_KEY) {
    notices.push(`The live checks are off until there is a TypeSafe key in ${join(configDir(homeDir), 'typesafe.key')} or TYPESAFE_AI_API_KEY. The fixed rules and reviews work without it.`);
  }
  const old = readJson(join(configDir(homeDir), 'guard.json'));
  if (old) {
    const lost = Object.entries({ ...old.customRules, extraRedactions: old.extraRedactions || old.customRules?.extraRedactions }).filter(([, v]) => Array.isArray(v) && v.length > 0).map(([key]) => key);
    notices.push(
      `${join(configDir(homeDir), 'guard.json')} has no effect any more. Counsel has one behavior and no settings.${lost.length > 0 ? ` These no longer apply: ${lost.join(', ')}.` : ''} You can delete it.`,
    );
  }
  return { installed: files, removed: removeApprove(homeDir), notices, problems };
}

export function uninstall({ homeDir = homedir() } = {}) {
  const { files, problems } = eachPlace(homeDir, ({ client, hooks, rules }) => {
    if (hooks) changeHooks(hooks, client, null);
    else changeRules(rules, null);
  });
  return { cleaned: files, removed: removeApprove(homeDir), problems };
}
