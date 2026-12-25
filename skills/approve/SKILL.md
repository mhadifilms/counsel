---
name: approve
description: >
  Inspect all actions blocked by Counsel's Jev guardrail, review agent appeal
  proofs, and guide the human owner to manually approve (or reinforce block on)
  an action while teaching the guardrail owner-approved precedents.
---

# `/approve` — Counsel Manual Override & Precedent Teaching

Use this command when the human owner types `/approve` (with or without a `blockId`) to inspect blocked actions and manually override or reinforce Counsel's guardrail.

## Strict Authority Boundary (Enforced by Layer 0)
- **Agents cannot self-approve.** Counsel's Layer 0 deterministic hook hard-blocks agents from executing `counsel approve` or mutating `~/.config/counsel` / `~/.cache/counsel/approvals` via shell or file edits.
- The agent's role during `/approve` is **read-only inspection** (`counsel_guard_pending`) + giving the human the exact copy-paste terminal command to run.

## Procedure
1. **No argument (`/approve`):**
   - Call the read-only MCP tool `counsel_guard_pending` (or read-only `counsel guard pending`) to list all pending blocked incidents (`blockId`, timestamp, tool, target/command, block reason, and any agent appeal rounds/proofs).
   - Present a concise numbered table of pending blocks and print the exact terminal command for each option:
     - Approve once & teach guardrail: `counsel approve <blockId> --teach "<reason>"`
     - Approve for this session & teach: `counsel approve <blockId> --session --teach "<reason>"`
     - One-off approval without teaching: `counsel approve <blockId> --no-teach`
     - Reinforce block & teach guardrail to keep blocking: `counsel approve <blockId> --reject --teach "<reason>"`
2. **With a `blockId` (`/approve blk-xxxxxx [note]`):**
   - Look up `<blockId>` via `counsel_guard_pending` and summarize the exact blocked command/diff, why Counsel blocked it, and any appeal proofs submitted.
   - Print the exact terminal command for the human owner to run (`counsel approve <blockId> --teach "<note>"`), wait for them to confirm they ran it, and then retry the approved action cleanly (Counsel will honor the minted `actionHash`-pinned ticket in `<1ms`).
