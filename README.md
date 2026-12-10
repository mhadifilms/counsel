# Counsel

**Silent, model-agnostic pre-PR counsel for coding agents.** Catch wheel-reinvention, wrong-premise work, decision conflicts, and cross-file bugs **before writing code** and **before opening a pull request** — on **any** Git repository, with **zero npm dependencies**.

- **Silent by default (zero workflow disruption):** Runs quietly in the background so your agent self-corrects wheel-reinvention, drift, and bugs on its own—never blocking fire-and-forget / unattended prompts with chatty questions. Switch to `--interactive` (or `interactionMode: "interactive"`) only when *you* ask the agent to explore or question you.
- **Model-agnostic & zero repo lock-in:** Gives the exact same silent quality loop to **any** coding agent or model (Claude, Codex, Gemini, Cursor, OpenCode, or smaller/cheaper models) across TypeScript, JavaScript, Python, Go, Rust, Java, Ruby, Prisma, SQL, and polyglot monorepos.
- **Ultra-low cost:** Stage 1 & Stage 2 run on [TypeSafe Jev (System One)](https://docs.typesafe.ai) at **$0.042 / 1M input tokens** ($0 output, ~50–400ms per check, ~$0.0001–$0.0018/run) with SHA-256 fingerprint caching ($0.00 on repeats).
- **Minimal local subscription burn:** Clean, low-risk diffs pass in Stage 2 (`$0.00` local LLM spend). Stage 3's fresh-context adversarial verifier fires **only** when Jev flags elevated bug/security/cross-file risk or an untouched sibling registry — with automatic backend fallback (`openai`-compat → `claude` → `codex` → `gemini`).

---

## How the 3-Stage Loop Works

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

Exposes 5 MCP tools: `counsel_discover`, `counsel_plan`, `counsel_debate`, `counsel_diff`, and `counsel_status`. Pair with [skills/counsel/SKILL.md](skills/counsel/SKILL.md).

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
