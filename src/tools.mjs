/** One view of a tool call, whichever client and tool it came from. */
import { resolve } from 'node:path';

const SHELLS = new Set(['bash', 'exec', 'exec_command', 'shell', 'shell_command', 'run_command', 'write_stdin']);
const EDITS = new Set(['edit', 'write', 'multiedit', 'notebookedit', 'apply_patch', 'applypatch', 'edit_file', 'write_file']);

const READ_NAME_RE = /(?:^|_)(?:get|list|read|search|describe|inspect|view|find|whoami|status|show|count|wait)(?:_|$)/i;
const CHANGE_WORD_RE =
  /(?:^|_)(?:create|update|edit|delete|remove|write|send|post|put|patch|set|add|run|exec|call|apply|merge|push|deploy|approve|trash|untrash|cancel|kill|stop|start|restart|reply|forward|share|upload|resolve|label|unlabel|insert|append|clear|copy|move|rename|chmod|revoke|grant|archive|save|submit|publish|import|record|register|close|configure|retry|rerun|delegate|release|settle|mark|unmark|query|sql|mutate)(?:_|$)/i;
const CHANGE_INPUT_RE =
  /\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|INDEX)|ALTER\s+TABLE|TRUNCATE\s+TABLE|REPLACE\s+INTO)\b|"(?:method|http_method)"\s*:\s*"(?:POST|PUT|PATCH|DELETE)"/i;

function onlyReads(rawName, name, input) {
  if (/^mcp__counsel__counsel_/.test(rawName)) return true;
  return READ_NAME_RE.test(name) && !CHANGE_WORD_RE.test(name) && !CHANGE_INPUT_RE.test(JSON.stringify(input).slice(0, 2000));
}

/** The files an edit touches, including those named inside a patch. */
function editedPaths(input) {
  const named = [input.file_path, input.notebook_path, input.path, input.Path, input.target_file];
  const patch = String(input.patch || input.input || input.command || '');
  const patched = [...patch.matchAll(/^\*\*\*\s+(?:(?:Update|Add|Delete)\s+File|Move\s+to):\s+(.+?)\s*$/gm)].map((m) => m[1]);
  return [...new Set([...named.filter((p) => typeof p === 'string' && p.trim()), ...patched])];
}

/**
 * { client, rawName, name, input, cwd, external, kind, command, paths }. `kind` is 'shell', 'edit',
 * 'tool' (a connected service) or 'read' (nothing to check). `cwd` is null when nobody knows it.
 */
export function readCall(event, client) {
  const agy = event.toolCall;
  const rawName = String((agy ? agy.name : event.tool_name) || '');
  const input = (agy ? agy.args : event.tool_input) || {};
  const external = /^mcp__/i.test(rawName);
  const name = rawName.split('__').pop().split('.').pop().toLowerCase();
  const workspace = event.cwd || event.workspacePaths?.[0] || process.cwd();
  const call = { client: agy ? 'antigravity' : client, rawName, name, input, external, paths: [], kind: 'read' };
  call.cwd = resolve(workspace, input.workdir || input.cwd || (agy && input.Cwd) || '');
  if (external) call.kind = onlyReads(rawName, name, input) ? 'read' : 'tool';
  else if (SHELLS.has(name)) {
    call.command = String(input.command || input.cmd || input.CommandLine || input.input || input.code || input.chars || '');
    // Text typed into a shell that is already running: only that shell knows its folder.
    if (name === 'write_stdin') call.cwd = null;
    call.kind = 'shell';
  } else if (EDITS.has(name)) {
    call.paths = editedPaths(input);
    call.kind = 'edit';
  } else if (/(?:pull_request|tool_call$)/.test(name)) call.kind = 'tool';
  return call;
}
