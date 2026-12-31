---
name: counsel
description: Have a second model challenge your plan before you write code, and review the committed branch before you push it or open a pull request. Use for any change that is more than a small fix, and when Counsel holds back a push.
---

# Counsel

A second model that has not seen your chat reads the repository and looks for what you missed. Use it quietly. Do not narrate the calls or paste their output unless the owner asks.

In every call, pass `repo` (absolute path of the checkout) and `task` (the branch name). The same `task` connects the plan to the review.

## Before the code

Skip this for a small fix in one file.

1. `counsel_discover` with `query`, a few words about what you plan to build. It is free. Read what it finds and reuse it where it fits.
2. `counsel_debate` with:
   - `goal`: the owner's request in their own words. Do not soften it to fit your idea.
   - `proposal`: your concrete plan, with files, approach and edge cases.
   - `decisions`: limits that somebody set, with who said it or where it is written.
3. Act on `action`:
   - `agreed`: start. The goal and plan are saved for the review.
   - `revise`: check each objection in the code. Change the proposal where it is right. Where it is wrong, send a `rebuttal` with the objection id and evidence. There are three rounds at most.
   - `escalate_human`: ask the owner the open question, briefly.
   - `verifier_unavailable`: go on carefully, and say that nobody checked the plan.

## Before a push or a pull request

1. Run the project's own checks and commit. Only committed work is reviewed.
2. `counsel_diff`. Add `goal` if you skipped the debate. It takes one to four minutes, so allow a long timeout.
3. Act on `action`:
   - `proceed` with `approved: true`: exactly this commit may be published. Push it with a command of its own.
   - `revise`: fix each real problem where it starts, commit and call it again. If a finding is wrong, send a `rebuttal` with file, line and evidence.
   - `verify_failed`: the review did not happen. Never report it as passed.

A new commit needs a new review. After the first fixes, only what changed is read again.

## When Counsel speaks up during the work

- **Stopped or held back:** the message says why and what to do. Do that, or tell the owner. Never go around it with another tool, a script or a different spelling.
- **Flagged:** the action still ran. Check that it is faithful to the request. Fix it, or mention the tradeoff in your reply.
- **A reminder at the end of your turn:** finish the step if the request covers it. If it does not, send your last reply again unchanged.
