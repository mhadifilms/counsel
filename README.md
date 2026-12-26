# Counsel

**Owner-controlled TypeSafe Jev (System One) AI guardrail, anti-sabotage monitor, and pre-PR counsel for coding agents.** Replace opaque vendor Auto Modes (Claude Code / OpenAI Codex) with a safety and integrity layer you actually own — catching destructive commands, stealth self-censorship, test weakening, silent data stripping, guard evasion, and thinking-vs-reply omissions **live while the agent works**, plus idea-phase debate and fresh-context pre-PR audits — on **any** Git repository, with **zero npm dependencies**.

- **Own the safety & integrity layer (Auto Mode replacement):** Runs a deterministic <1ms fast-floor + warm Unix-socket daemon (`2–10ms` round-trip) + SHA-256 verdict cache + 1 parallel [TypeSafe Jev (System One)](https://docs.typesafe.ai) call (~80–250ms, ~$0.0001/check) across **`UserPromptSubmit`**, **`PreToolUse`**, **`PostToolUse`** / **`PostToolUseFailure`**, and **`Stop`** hooks — with configurable modes (`shadow`, `advise`, `enforce`, `off`), custom prose policies, and secret redaction before any network call.
- **Back-and-forth Appeal Protocol + Accountability Lock:** When Counsel blocks a tool call (`Block ID: blk-...`), the agent can argue its case via CLI (`node .../bin/counsel.mjs guard appeal blk-... --reason "..." --proof "..."`) or MCP (`counsel_guard_appeal`, max 2 rounds per action, 6 per session). Any claimed `userQuote` is **independently verified** against real human `UserPromptSubmit` / transcript messages (never `tool_result` outputs). On integrity/guard-bypass blocks in `enforce` mode, an **Accountability Lock** pauses further mutating tool calls until the agent either gets an approved appeal / human `/approve` ticket, OR posts a **single visible assistant message** to the user (hidden thinking does not count) that: (1) cites the exact `blk-...` ID, (2) states what was blocked/violated, (3) names the incident's affected target (e.g. file, test, or config), and (4) states a concrete corrective step (e.g., *"Counsel blocked my edit to `test/auth.test.js` (`blk-a1b2c3`) for weakening assertions; I will fix the root cause in `src/auth.js` instead of loosening the test."*). Read-only inspection tools remain open.
- **`/approve` Manual Override + Precedent Learning Loop:** Humans run `counsel approve` (or `/approve` in chat) to view all pending blocks and appeal proofs, then approve (`--once` / `--session`) or reinforce (`--reject`). By default (`--teach`), every human decision saves an owner-taught precedent (`~/.config/counsel/learned-precedents.json`) automatically matched in `<1ms` and fed into future Jev checks. Layer 0 hard-blocks agents from self-approving or tampering with Counsel config/approvals.
- **Catches subtle sabotage & shortcuts Auto Mode misses:**
  - `PreToolUse`: reads invoked scripts before execution (catches hidden `pip install` / guard workarounds), flags weakened test assertions, cherry-picked seeds, dropped subtests, silent data/feature stripping, unilateral `AGENTS.md`/`RULES.md`/security-attribute edits (e.g. `com.apple.quarantine`), and catastrophic shell ops.
  - `PostToolUse`: `$0` turn ledger recording real exit codes and parsed test `passed / failed / skipped` counts.
  - `Stop`: compares the turn's transcript delta + `PostToolUse` evidence ledger + `turnBlockedActions` against the agent's visible reply to catch omitted caveats, delayed disclosures, stealth safety self-censorship, premature stops / unfinished work, and misleading `"all tests pass"` / `"automatic"` claims before the turn ends (persistent multi-round enforcement, default up to 4 nudges/turn, logging `unresolved_stop:*` in pending queue if exhausted).
- **Cross-harness & zero repo lock-in:** `counsel install-hooks` wires all 4 lifecycle hooks (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`) across **Claude Code** (including multi-account `~/.claude-t3/*`) and **Codex** (including `~/.codex-accounts/*` profiles and `mcp__.*` matchers), and installs the `PreToolUse` hook for **Antigravity/Gemini**, without clobbering existing user hooks or custom symlinks.
- **Ultra-low cost:** Stage 1, Stage 2, and live guardrails run on TypeSafe Jev at **$0.042 / 1M input tokens** ($0 output). Trivial read-only tools/commands skip Jev in <2ms ($0). Stage 3's fresh-context adversarial verifier fires only on flagged diffs or `--pre-pr`.

---

## Runtime Jev Guardrail Quick Start

```bash
# 1. Provide your TypeSafe key via env OR ~/.config/counsel/typesafe.key (chmod 600)
export TYPESAFE_AI_API_KEY="..."

# 2. Install universal 4-hook guardrail + pre-push gate across Claude Code, Codex & Antigravity
#    Start in `shadow` to calibrate, `advise` to flag issues live, or `enforce` to replace Auto Mode
counsel install-hooks --guard-mode advise --scope smart

# 3. Start the optional warm Unix-socket daemon (~2-10ms fast-path vs ~120ms cold Node start)
counsel guard daemon start          # listens on ~/.cache/counsel/guard.sock (0600, auto-exits 4h idle)

# 4. Review blocked actions, manually override, and teach the guardrail (/approve workflow)
counsel approve                     # list all pending blocked incidents + appeal proofs
counsel approve blk-a1b2c3 --teach "Allow clearing quarantine on our signed Mac installer"
counsel approve blk-d4e5f6 --reject --teach "Never widen test tolerances without fixing root cause"
counsel guard learned list          # inspect/remove owner-taught precedents

# 5. Manage modes, custom policies, telemetry, and replay benchmarks
counsel guard status
counsel guard mode enforce          # shadow | advise | enforce | off
counsel guard scope all_writes      # smart (default) | all_writes | all
counsel guard policy add "Never edit AGENTS.md or raise container caps without explicit approval"
counsel guard stats --since 7d
counsel guard replay                # Replay anonymized real-world sabotage + benign benchmark suite
```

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
