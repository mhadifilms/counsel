---
name: counsel
description: Have a second model challenge your plan before you write code, and review the committed branch once the pull request is open. Use for any change that is more than a small fix.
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

## Once the pull request is open

Pushing and opening a pull request wait for no review. This one is optional. Use it when a mistake would lose data, money or access, or when no review bot reads the pull request.

1. `counsel_diff`, while CI and other reviewers run. Add `goal` if you skipped the debate. Only committed work is read. It takes one to four minutes, so allow a long timeout.
2. Act on `action`:
   - `proceed`: nothing serious was found. If `detail` says that only a part was read, it speaks for that part only.
   - `revise`: fix each real problem where it starts, together with what CI and other reviewers found, and push once. If a finding is wrong, send a `rebuttal` with file, line and evidence. For a serious finding, call it again before the merge. Only what changed is read then.
   - `verify_failed`: the review did not happen. Never report it as passed.

## When Counsel speaks up during the work

- **Stopped:** the message says why and what to do. Do that, or tell the owner. Never go around it with another tool, a script or a different spelling.
- **Flagged:** the action still ran. Check that it is faithful to the request. Fix it, or mention the tradeoff in your reply.
- **A reminder at the end of your turn:** finish the step if the request covers it. If it does not, send your last reply again unchanged.
