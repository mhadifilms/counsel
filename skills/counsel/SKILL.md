---
name: counsel
description: >
  Silent background pre-PR counsel loop for any coding model: discovers existing
  code to reuse before writing (Ponytail v2), verifies alignment with repo/ticket/
  Slack context, and catches cross-file bugs before opening a PR — without
  disrupting the user's workflow or interrupting unattended tasks.
---

# Counsel (Silent by Default)

Run this **quietly in the background** to make your own work leaner, better aligned,
and bug-free before a PR is ever opened — **never** turn it into a questionnaire or
disrupt how the user likes to work.

## Core Workflow Rule

- **Default (`silent` mode — unattended / fire-and-forget safe):**
  Do **not** stop to ask the user questions you can answer yourself by reading the
  codebase, checking git history, reading linked issues/Slack/Gmail (if connected),
  or choosing the safe, minimal, reversible default. Fix wheel-reinvention, scope
  drift, sibling omissions, and bugs silently in your own loop before shipping.
- **When to ask the user:**
  1. The user **explicitly asked** to explore, brainstorm, or be questioned
     (pass `interactionMode: "interactive"`), **OR**
  2. You hit a genuinely unresolvable, high-stakes contradiction (e.g., an explicit
     decision directly forbids what was requested, or an irreversible/destructive
     action with no safe default).
- **Zero ceremony:** Do not narrate Counsel tool calls or dump raw scores/telemetry
  into chat replies unless the user asks.

## Silent Loop (Model-Agnostic)

### 1. Before writing non-trivial code
1. Call `counsel_discover` (`$0.00`) with a short description of what you plan to
   build. Read the top `reuseCandidates` and apply the Ponytail ladder:
   - Already in the codebase? Reuse or extend it instead of reinventing a parallel helper/job.
   - Covered by stdlib or native platform features? Use those.
   - Fix root causes at the owning layer rather than wrapping symptoms.
2. If your host already has Slack, Linear, or Gmail connected and a single specific
   fact could change *what* you build, look up that narrow thread/issue silently.
   Never dump unrelated private messages into downstream tools.
3. Call `counsel_plan` (`interactionMode: "silent"` by default, or `"interactive"`
   when the user invited questions).
   - `reuse_existing` / `simplify` / `revise`: self-correct silently and proceed.
   - `clarify`: only pause to ask when in `interactive` mode; in `silent` mode,
     resolve from code/context and pick the minimal safe default.

### 2. Before opening or updating a PR
1. Run the repository's normal tests and linters.
2. Call `counsel_diff` (`base: "origin/main"` for branch changes, or `mode: "working"`
   while iterating).
   - Clean, low-risk diffs return `proceed` in ~100ms (`$0.00` extra LLM spend).
   - Elevated bug, security, or untouched sibling-registry risk automatically runs
     the scoped fresh-context verifier (`auto` tries `openai`-compat → `claude` →
     `codex` → `gemini`).
3. Fix every concrete verified defect silently at its root owner, re-run `counsel_diff`
   until `proceed`, and ship.
