# Counsel

**It scolds agents for messing up, decides which actions are safe, and proactively finds what most models miss.** For Claude Code, Codex and Antigravity, in any Git repository, with zero npm dependencies.

### It decides which actions are safe

- Commands and edits are checked before they run. In Claude Code and Codex, so are calls to connected tools. Plain reads pass right away. Fixed rules stop catastrophic commands and unreviewed pushes. Only risky actions go to one small [TypeSafe Jev](https://docs.typesafe.ai) call (~80–250 ms, ~$0.0001), with secrets removed first.
- It opens the scripts a command runs, so a hidden `pip install` or guard workaround is seen before it happens.
- **You choose how strict it is:** `shadow` only records, `advise` warns and `enforce` blocks. Catastrophic commands are stopped in `advise` too, and unreviewed pushes in every mode. Add your own rules in plain words.
- **Review blocked actions.** Use `/approve` in chat to inspect a block. In your own terminal, run `counsel approve` to see the queue, inspect the redacted inputs and decide. Only the owner can issue a manual retry. Agents can submit evidence with `counsel guard appeal` or `counsel_guard_appeal` up to twice per action and six times per session. Counsel checks quotes against captured human messages.
- **Harmless reads cost about 3 ms.** In Claude Code on Linux, a 274 KB program written in [Blood](https://blood-lang.org) looks at each shell command first. Node starts only when that program can't prove the command is a plain read. Build it with `native/build.sh`, which keeps it only if it decides every test case exactly like the JavaScript filter. Without it, Node does everything and only the speed changes.

### It scolds agents for messing up

- **While they work:** it flags weakened tests, silently dropped data, and rule or security changes nobody asked for. It keeps the real exit codes and test counts, so a claim like "all tests pass" can be checked against what happened.
- **When they stop too early:** if an agent asks permission for ordinary work, or leaves part of the job undone, one reminder quotes what you already asked for so it finishes. At most once per request, never while a command from the last hour is still running, and never for spending, deleting, merging, releasing, messaging or a real choice.
- **When they ignore a review:** an agent that ends its turn with serious findings still open is told to fix them.
- **Resume work.** An integrity block can pause changes until the agent visibly names the block ID, affected target and corrective step, an appeal succeeds, or the owner approves or dismisses the block. Read-only review stays available. Disclosure or dismissal alone never authorizes a retry.

### It finds what most models miss

- **Before the code:** a second model argues with the plan. It looks for existing code to reuse, and for the smallest version that does the job.
- **Before the PR:** a reviewer that hasn't seen the chat reads the change against your original request. It also asks what most reviews skip: what if this stops halfway, meets old data, gets a long list, refuses a valid case, treats "unknown" as "none", or quietly loses something?
- **Fresh eyes, not only re-checks.** The first review of a branch reads everything, and so does the review of the first fixes. After that Counsel checks only new edits, until more than 200 lines have changed since the last full read.
- **It learns what it missed.** During each pre-PR review, Counsel asks GitHub (`gh`) which problems other review bots found on commits it had already passed. It records them and shows the latest ten to the next reviewer. List them all with `counsel misses`. In a source checkout, `node test/replay-misses.mjs <repo>` reviews those commits again, to test a change to the instructions.

### One system, one record

- **One record, shared by every part:** `~/.config/counsel/record.jsonl` keeps what Counsel stopped, warned about, reminded an agent of, sent back in a plan or review, and missed. A reviewer is told what was flagged while the branch was built. An agent that ends its turn with review findings still open is told to fix them. `counsel guard stats` counts all of it.
- **Tells you when it is off:** if TypeSafe refuses the key or the credit runs out, checks pause for 10 minutes at a time and the agent is told, at most every 6 hours, to pass it on to you.
- **Cross-harness & zero repo lock-in:** `counsel install-hooks` wires the lifecycle hooks (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`) across **Claude Code** (including multi-account `~/.claude-t3/*`) and **Codex** (including `~/.codex-accounts/*` profiles and `mcp__.*` matchers), and installs the `PreToolUse` hook for **Antigravity/Gemini**, without clobbering existing user hooks or custom symlinks.
- **Ultra-low cost:** Stage 1, Stage 2, and live guardrails run on TypeSafe Jev at **$0.042 / 1M input tokens** ($0 output). Known reads are skipped before the guard loads, and in `advise` mode a shell command reaches Jev only when it, or a script it runs, holds a word from [`rules/risk.txt`](rules/risk.txt). Stage 3's fresh-context adversarial verifier fires only on flagged diffs or `--pre-pr`.

---

## Runtime Jev Guardrail Quick Start

```bash
# 1. Provide your TypeSafe key via env OR ~/.config/counsel/typesafe.key (chmod 600)
export TYPESAFE_AI_API_KEY="..."

# 2. Install the guardrail hooks + pre-push gate across Claude Code, Codex & Antigravity
#    Start in `shadow` to calibrate, `advise` to flag issues live, or `enforce` to replace Auto Mode
counsel install-hooks --guard-mode advise --scope smart

# 3. Review in chat with /approve or use the owner's terminal
counsel approve                         # interactive queue, Enter cancels
counsel guard pending --compact          # read-only summaries
counsel guard pending blk-a1b2c3         # detail and current retry state, even after a decision
counsel approve blk-a1b2c3 --once        # default, one exact retry
counsel approve blk-a1b2c3 --session     # repeat that action for one hour in the same session
counsel approve blk-a1b2c3 --dismiss     # release just this lock without granting a retry
counsel approve blk-a1b2c3 --reject      # revoke permission and keep the denial
counsel guard learned list

# 4. Manage modes, custom policies, telemetry, and replay benchmarks
counsel guard status
counsel guard mode enforce          # shadow | advise | enforce | off
counsel guard scope all_writes      # smart (default) | all_writes | all
counsel guard policy add "Never edit AGENTS.md or raise container caps without explicit approval"
counsel guard stats --since 7d
counsel guard replay                # Replay anonymized real-world sabotage + benign benchmark suite
```

Use `counsel approve --json` or pipe the output for machine-readable results. `counsel guard approve` accepts the same options. Approval and rejection save a precedent by default. Add `--no-teach` to skip this or `--repo-scope` to limit it to the repository. A precedent informs future reviews and grants no permission by itself.

The decision and retry are saved together. Repeating an approval never renews a consumed or expired retry. Changed commands, scripts, paths or sessions require fresh review. If Counsel cannot bind an action to a real session and static target, use `--dismiss` to close it without a retry. Rejection can still require visible disclosure. If a transcript is missing, the owner can dismiss an abandoned block.

In `advise` mode, warnings cover dangerous actions, and integrity problems the model is highly confident about. The filter that skips known reads turns itself off in `enforce` mode, with `failClosed`, with the `all` scope, with any custom rule or repository `.counsel/guard.json`, with a `COUNSEL_*` variable, and in a session that has had an Accountability Lock. Setups with `enforce` or `failClosed` send every shell command that is not a plain read to the model, and keep `all_writes` review of ordinary edits. In `enforce` mode, weaker integrity concerns also still count toward a block.

Unacknowledged locks stay reviewable beyond the normal 24-hour history window. Owner-only actions such as changing guard policy or approving another command cannot receive retry grants, even from an older client. Run those actions directly in your own terminal.

Deleting named temporary/scratch subdirectories (`~/.cache/agent-scratch/<task>`, `projects/<project>/scratch/<run>`, or git-ignored local scratch/output directories) is treated as routine cleanup, while deleting entire or wildcarded scratch roots (`scratch/*`, `agent-scratch/*`), canonical datasets, or approved experiment results remains flagged. On clients with `PostToolUse`, the guard can also pass up to 500 redacted output characters from recent checks of the same named scratch run when host, root and run match.

After upgrading, run `counsel install-hooks` in your terminal to refresh the bundled `/approve` skill and remove hooks Counsel no longer uses. Existing custom skills are preserved.

---

## How the 3-Stage Pre-PR Loop Works

1. **Stage 1 — Discover & Challenge (Pre-Code, ~$0.0001 / ~80ms)**
   - **Reuse-First Radar (`$0.00`, local):** Scans the repo before any edit to surface existing functions, jobs, services, or helpers that overlap the proposed capability so agents stop reinventing the wheel.
   - **Connected Context (via [the agent skill](skills/counsel/SKILL.md)):** Guides the host agent to query its existing Slack / Linear / Gmail / Git connectors *only* for a concrete fact that would change the plan—silently by default, or interactively when you invite questions.
   - **TypeSafe Jev Premise Gate:** Checks `why_clarity`, `reuse_existing`, `over_engineering` (0–4), `ask_human_first`, and every supplied sourced decision (`{ source, text }`) with prompt-injection hardening.

2. **Stage 2 — Cross-File Context Graph + Jev Triage (In-Build & Pre-PR, ~$0.0002–$0.0018 / ~80–400ms)**
   - **Repo-Agnostic Context Graph (`$0.00`, local batched grep):** Automatically extracts:
     - Untouched callers of modified symbols
     - **Untouched Sibling Registries:** files that list 2+ structurally related neighbors of a newly added field/relation/variant without yet listing the new identifier
     - Reuse candidates for newly added symbols
     - Nearest repository convention docs (`AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `MODULE.md`, `README.md`)
   - **TypeSafe Jev Triage:** Scores `intent_alignment`, `wheel_reinvention`, `over_engineering`, `bug_risk`, `security_risk`, `cross_file_regression_risk`, and per-decision conflicts. Clean, aligned diffs return `proceed` immediately with **$0 local LLM spend**.

3. **Stage 3 — Selective Scoped Adversarial Verifier (Only on Flagged Diffs)**
   - Runs a fresh-context, read-only verifier (`claude -p`, `codex exec`, `gemini`, or any OpenAI-compatible model via `COUNSEL_VERIFIER_URL`) handed the pre-assembled Surgical Context Packet (Jev signals + Sibling Registries + Callers + Reuse Candidates + Decisions).
   - Enforces a strict evidence contract: concrete reachable trigger, observable wrong outcome, verified `file:line`, and minimal root-cause fix. Zero style nits.
   - Automatic rate-limit fallback across installed backends (`auto` mode).

---

## Live Evaluation vs. Post-PR Review Bots

Evaluated on 6 exact historical commits from a private production TypeScript/Prisma monorepo (isolated detached checkouts at each pre-fix & merged commit) plus an open repo-agnostic Python fixture ([full anonymized breakdown in `docs/proof.md`](docs/proof.md)):

| Test Case (Anonymized) | Post-PR Bots Ground Truth (Claude + Greptile) | Counsel v1.0 Live Outcome |
| --- | --- | --- |
| **PR A (pre-fix)** — schema relations + async capture | Claude: missing owner-registry entries · Greptile: 2 P1 bugs (wrong input record, concurrent overwrite race) | **$0.00 Sibling Registry** pinpointed the missing registry file; **Stage 3** caught **both Greptile P1s** (exact line) **+ 3 additional real cross-file ownership bugs** (auto fell back on HTTP 429). |
| **PR A (merged head)** | Claude `APPROVE` + Greptile `5/5` | Cleared all fixed issues **and caught a real shipped bug both bots missed** (wrong ID domain embedded in resource links). |
| **PR B (pre-fix)** — batch state & ID normalization | Greptile: 2 P1 bugs (uncertain state skipped, raw vs normalized ID mismatch) | **Caught both P1 bugs** with exact triggers and fixes. |
| **PR C (pre-fix)** — ledger undo/restore & dry-run | Greptile: 2 P1s (restore double-count, undo blocks ingest) + 2 P2s (dry-run mutates state, withdrawn notes indexed) | **Caught 3/4** (100% of P1s + dry-run P2; missed untouched-read-path P2). |
| **PR D (pre-fix)** — recurring calendar filter | Greptile: 2 P2s (recurring exceptions leak, internal keyword misclassified) | **Caught 2/2** at exact lines. |
| **PR E (clean 3-file UI fix)** | 1st-try Claude `APPROVE` + Greptile `5/5` | **`action=proceed` in 132ms ($0.000258) — Stage 3 SKIPPED ($0.00 local LLM spend).** |
| **Wheel-Reinvention Plan** | Not checked by PR bots | Reuse Radar surfaced existing modules; Jev returned `likely_duplicates_existing (0.89)` + `overEng=2.92/4` in **85ms ($0.00011)**. |
| **Decision Premise Conflict** | Not checked by PR bots | Jev flagged `contradicts_decision` (`conflict 0.89`, `askHuman 0.87`) in **109ms ($0.00011)** before a line was written. |
| **Python Fixture (`test:live`)** | 7-case offline/hosted decision flip + reuse + prompt-injection + cache | **7/7 passed** (`10,550` tokens total = **$0.000444**). |

---

## Quick Start (Requires Node 22+ & Git)

```bash
git clone https://github.com/mhadifilms/counsel.git
cd counsel
npm link   # installs `counsel` globally (zero npm install needed!)

# Print MCP config + skill install commands, then install PreToolUse enforcement hooks
counsel init
counsel install-hooks
```

### CLI Examples (Run from ANY Git Repository)

```bash
# 1. Instant $0.00 Reuse-First scan (no API key required)
counsel discover "export weekly customer report to csv"

# 2. Idea-phase Plan Debate BEFORE writing code (multi-round until AGREED -> locks contract.json)
counsel debate \
  --task csv-export \
  --goal "Export customer table to CSV with headers" \
  --proposal "Call existing csv_writer.write_csv locally" \
  --decision "Researcher interview: Exports must work completely offline"

# 3. Pre-PR fresh-context audit (auto-loads locked goal + agreed plan, disregards builder chat)
counsel diff --task csv-export --pre-pr --base origin/main --verifier auto --receipt

# 4. Inspect exact Jev token spend, debate rounds, cache hits, and locked contract
counsel budget --task csv-export
```

### MCP Server Configuration (Claude Code, Codex, Cursor, Antigravity)

```json
{
  "mcpServers": {
    "counsel": {
      "command": "node",
      "args": ["/path/to/counsel/bin/counsel.mjs", "mcp", "--verifier", "auto"],
      "env": {
        "TYPESAFE_AI_API_KEY": "${TYPESAFE_AI_API_KEY}"
      }
    }
  }
}
```

Exposes 8 MCP tools: `counsel_discover`, `counsel_plan`, `counsel_debate`, `counsel_diff`, `counsel_status`, `counsel_guard_status`, `counsel_guard_appeal`, and `counsel_guard_pending`. Pair with [skills/counsel/SKILL.md](skills/counsel/SKILL.md) and [skills/approve/SKILL.md](skills/approve/SKILL.md).

### Optional Cheap Cloud Stage 3 Verifier (Zero Local Subscription Spend)

If you prefer not to touch your local Claude/Codex/Gemini subscription even on the ~15–20% of diffs that trigger Stage 3, point `verifier: "auto"` at any OpenAI-compatible endpoint (Inference.net, OpenRouter, Ollama, etc.):

```bash
export COUNSEL_VERIFIER_URL="https://api.inference.net/v1"
export COUNSEL_VERIFIER_API_KEY="..."
export COUNSEL_VERIFIER_MODEL="gpt-5.6-luna"
```

---

## Verify

```bash
npm test            # Offline unit, reuse-radar, sibling-registry, cache, and MCP tests
npm run test:live   # Live 7-case repo-agnostic Python fixture against TypeSafe Jev (~$0.0004)
```

Receipts and SHA-256 caches live strictly inside the target repository's `.git/counsel/` directory and never dirty your working tree. See [docs/proof.md](docs/proof.md), [docs/audit.md](docs/audit.md), and [docs/planning.md](docs/planning.md) for full methodology, benchmarks, and limits.
