---
name: counsel
description: Have a blind sub-agent challenge your plan before you write code, and review the committed branch before you open the pull request. Use for any change that is more than a small fix.
---

# Counsel

A sub-agent that has not seen your chat reads the repository and looks for what you missed. Use it quietly. Do not narrate the calls or paste their output unless the owner asks.

In every call, pass `repo` (absolute path of the checkout) and `task` (the branch name). The same `task` connects the plan to the review.

## How a review runs

Counsel starts no model. Both `counsel_debate` and `counsel_diff` take two calls:

1. The first returns `action: "ask_reviewer"` and a `prompt`. Start **one** new sub-agent and give it that prompt word for word. It must be blind: no fork of this chat, no summary, no opinion of yours. `detail` says which model to use.
2. Call the same tool again with the same `repo` and `task`, and the reply as `answer`. Leave the rest out. The result says what to do.

If you can start no sub-agent, go on, and tell the owner that nobody checked it. Never write the answer yourself.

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

## Before the pull request

Skip this for a small fix. No push or pull request is held back for it.

1. Commit, then `counsel_diff`. Add `goal` if you skipped the debate. Only committed work is read.
2. Act on `action`:
   - `proceed`: nothing serious was found. If `detail` says that only a part was read, it speaks for that part only.
   - `revise`: fix each real problem where it starts, and commit. If a finding is wrong, send a `rebuttal` with file, line and evidence. After a serious finding, call it once more. Only what changed is read then.

An error means that the review did not happen. Never report it as passed.

## When Counsel speaks up during the work

- **Stopped:** the message says why and what to do. Do that, or tell the owner. Never go around it with another tool, a script or a different spelling.
- **Flagged:** the action still ran. Check that it is faithful to the request. Fix it, or mention the tradeoff in your reply.
- **A reminder at the end of your turn:** finish the step if the request covers it. If it does not, send your last reply again unchanged.
