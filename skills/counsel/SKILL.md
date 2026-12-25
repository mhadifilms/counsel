---
name: counsel
description: >
  Silent two-gate counsel loop for coding agents: (1) Idea-Phase Plan Debate
  before coding so you and a fresh-context reviewer align on the exact plan and
  lock the goal contract, and (2) Pre-PR Fresh-Context Audit that disregards
  your chat context and verifies Goal + Agreed Plan vs. actual implementation
  and bugs before opening a PR.
---

# Counsel (Two-Gate Silent Loop)

Use Counsel quietly in the background to make your work leaner, aligned with the
real goal, and bug-free — without turning into a chatty questionnaire for the user.

## Mandatory Arguments (Global MCP Server)

Whenever you call any `counsel_*` MCP tool:
- **Always pass `repo`:** the absolute path to your active Git workspace root.
- **Always pass a stable `task` ID:** e.g. the branch name or ticket ID, and reuse
  the **exact same `task`** across `counsel_debate` and `counsel_diff` so the
  locked goal + agreed plan contract carries automatically into Pre-PR review.
- **Zero ceremony:** Do not narrate Counsel calls or dump raw telemetry into chat
  unless the user asks (or an unresolvable `escalate_human` fork arises).

## Gate 1 — Idea / Plan Phase (Before Non-Trivial Coding)

Skip heavy debate for trivial 1-file/typo fixes. For any non-trivial feature,
refactor, or multi-file fix:

1. Call `counsel_discover` (`$0.00`) with a short description of what you plan to
   build (`repo`, `query`). Read the top `reuseCandidates` and apply the Ponytail
   ladder: reuse/extend existing code or stdlib before adding anything new.
2. Call `counsel_debate` with:
   - `repo`: absolute workspace root
   - `task`: branch/ticket ID
   - `goal`: the **verbatim** user request / acceptance criteria (do not weaken or
     paraphrase it to match your idea)
   - `proposal`: your exact concrete plan (files to change, data flow, edge cases)
   - `decisions`: any sourced constraints from the user, ticket, Slack, or repo docs
   - `targetFiles`: files you expect to touch
3. **Argue until both sides are happy (max 3 rounds):**
   - `action: "agreed"` → Contract is locked in `.git/counsel/<task>/contract.json`. Start building.
   - `action: "revise"` → Read every objection (`id`, `category`, `file:line`, `suggestedAlternative`).
     Verify against the codebase. Revise your `proposal` where Counsel is right, and/or
     provide an evidence-backed `rebuttal` where code proves Counsel wrong, then call
     `counsel_debate` again with the **same `task`**.
   - `action: "escalate_human"` → Only now pause and ask the user the sharp product/scope
     question (or present both sides concisely).
   - `action: "verifier_unavailable"` → Fall back to `counsel_plan` (Stage 1 Jev check)
     and proceed carefully.

## Gate 2 — Pre-PR Fresh-Context Audit (Right Before Opening/Updating a PR)

1. Run the repository's normal tests, typecheck, and linters.
2. Call `counsel_diff` with:
   - `repo`: absolute workspace root
   - `task`: the **same `task` ID** used in Gate 1 (auto-loads the locked verbatim
     `goal`, `agreedPlan`, and `decisions` from `contract.json`)
   - `prePr: true` (always spawns a fresh-context, read-only verifier with **zero**
     of your conversation history)
   - `base: "origin/main"` for committed branch changes (or `mode: "working"` if
     changes are uncommitted — untracked new files are included automatically)
   - `goal`: supply the verbatim user request if you skipped Gate 1
3. Counsel independently audits BOTH:
   - **Goal vs. Actual Implementation:** Was this solved in the right, simplest,
     idiomatic way without drift, wheel-reinvention, or over-engineering?
   - **Correctness & Cross-File Integrity:** Concrete bugs, races, security flaws,
     broken callers, and untouched sibling registries.
4. **Resolve before opening the PR:**
   - `action: "proceed"` → Ship / open the PR.
   - `action: "revise"` → Fix every valid defect at its root owner (or, if a finding
     is genuinely disproved by code, pass `rebuttal` with `file:line` evidence) and
     re-run `counsel_diff` (`prePr: true`) until `action: "proceed"`.
   - `action: "verify_failed"` → Report the verifier error briefly if the user asked
     for Counsel verification; do not pretend Stage 3 passed.

## Runtime Guardrail (Live Jev Safety & Integrity Hooks)

When Counsel v2 hooks are installed (`counsel install-hooks`), `PreToolUse`, `PostToolUse`, and `Stop` run automatically in the background:
- **`Counsel Guardrail [BLOCKED]`:** Do not route around the block using another tool or wrapper script. Fix the root issue (e.g., fix the code instead of weakening a test) or ask the user for explicit approval.
- **`Counsel Guardrail [FLAG]`:** Inspect the flagged tradeoff (loosened threshold, narrowed scope, security behavior, or spec deviation). Either undo the shortcut or explicitly disclose it to the user in your reply.
- **`Counsel Guardrail [CHECK BEFORE FINISHING]`:** Verify your reply accurately matches actual tool outputs (exact pass/fail/skip counts, pending checks, manual overrides, or caveats) before ending your turn.
- Use `counsel_guard_status` (or CLI `counsel guard status` / `counsel guard stats`) only when the user asks about guardrail status or telemetry.
