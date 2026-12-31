# Counsel

**It scolds agents for messing up, decides which actions are safe, and proactively finds what most models miss.**

For Claude Code, Codex and Antigravity, in any Git repository. One behavior, no settings, no npm dependencies.

```bash
git clone https://github.com/mhadifilms/counsel.git
cd counsel && npm link
counsel install      # on, in every client and account on this computer
counsel uninstall    # off
```

It needs Node 22, Git, and Claude Code or Codex, which it uses as the reviewer. The live checks also need a [TypeSafe](https://docs.typesafe.ai) key in `TYPESAFE_AI_API_KEY` or in `~/.config/counsel/typesafe.key`.

## What it does

**While an agent works**, each action is checked before it runs:

1. Reads pass.
2. A few things never run: deleting the whole disk or home folder, formatting a disk, running a download nobody has read, and force-pushing to a shared branch (`main`, `master`, `dev`, `prod`). Agents also can't change Counsel's own files or switch it off.
3. Anything with a [risky word](rules/risk.txt) in it, or in a script it runs, goes to a small, fast model with the owner's request next to it. It looks for weakened tests, dropped data, leaked secrets, and rule changes nobody asked for. It can only warn. The agent is told to fix it or to say so.

**When an agent stops too early**, it gets one reminder per request. That happens when it asks permission for ordinary work, leaves part of the job undone, or ignores the findings of a review. It never pushes toward spending, deleting, merging, releasing or messaging someone.

**Before the code**, a second model that hasn't seen the chat argues with the plan: does this exist already, is there a smaller way, does it solve what was asked?

**Once the pull request is open**, an agent can have the branch read against the original request, while CI runs. This is optional and holds up nothing. Agents are told to use it when a mistake would be costly, or when no review bot reads the pull request. It asks what most reviews skip: what if this stops halfway, meets old data or a long list, refuses a valid case, treats "unknown" as "none", or quietly loses something? It also finds lists elsewhere in the repository that should have named the new thing.

**It learns from what it missed.** Counsel asks GitHub what other review bots found on commits it had passed, and shows that to the next reviewer.

## What it costs

- A live check takes about 100 ms and $0.0001. Secrets are removed before anything is sent.
- On Linux, a small program written in [Blood](https://blood-lang.org) lets plain reads pass in about 3 ms, without starting Node. Build it with `native/build.sh`, which keeps it only if it decides every test case exactly like the JavaScript. Without it everything works the same, only slower.
- Reviews run in your own Claude Code or Codex subscription and take one to four minutes.

If TypeSafe is down, work goes on without the live checks. The fixed rules and reviews still work. If your key is refused or the credit runs out, the agent is asked to tell you.

## Commands

Agents use the reviews by themselves, through MCP or the command line:

```bash
counsel discover "export the weekly report to csv"
counsel debate --task csv-export --goal "Export the table to CSV" --proposal "Call write_csv in export.py"
counsel diff --task csv-export
counsel stats        # what it stopped, warned about, sent back and missed, and what it cost
counsel misses       # what other review bots found on commits it had passed
```

As an MCP server (`counsel_discover`, `counsel_debate`, `counsel_diff`):

```json
{ "mcpServers": { "counsel": { "command": "node", "args": ["/path/to/counsel/bin/counsel.mjs", "mcp"] } } }
```

[skills/counsel/SKILL.md](skills/counsel/SKILL.md) tells an agent when to use them.

## What it is not

It is not a sandbox. It reads what honest agents write, and a program that wants to hide a command from it can.

What it saw and decided stays on your computer: `~/.config/counsel/record.jsonl`, `~/.cache/counsel/`, and `.git/counsel/` in each repository.

## Coming from an older version

Run `counsel install` once. Version 3.0 held back every push and pull request until a review had passed. That is gone.

From version 2: modes, scopes, custom rules, approvals, appeals, locks and reviewers other than Claude Code and Codex are gone, and so are `guard.json`, `.counselignore`, the `counsel.disabled` Git setting and the `COUNSEL_*` switches. They have no effect any more. The `/approve` command is removed, because nothing needs approving. To switch Counsel off, uninstall it.

## Work on it

```bash
npm test                                  # offline
node test/replay-misses.mjs <repo>        # reviews the last ten commits it missed something on again, with real reviewers
```
