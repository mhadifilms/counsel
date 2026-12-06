# Before the agent chooses what to build

The current prototype can evaluate a proposal after someone has assembled a brief. Its first call already requires the goal, sourced decisions and proposal. It neither discovers a stakeholder nor asks a follow-up question. Its plan receipt records a model judgment. A person can disagree with a plan that has that receipt. The CSV trial exercised the judgment step with supplied evidence. It says nothing about whether the agent would have found the right evidence or thought to ask for it.

## Start in the existing conversation

The behavior to test is simple. Before committing to an approach, the coding agent identifies what the requester wants to change for whom, checks whether the current system already achieves it, and looks for evidence that would make its first idea a bad choice. A straightforward task can take the ordinary path immediately. A live ambiguity deserves attention when two plausible answers lead to materially different work. A question whose answers lead to the same implementation is usually a question the agent can skip.

Personal context has several distinct uses. The requester can point to the original pain. An affected user can explain when it occurs. A maintainer can describe the supported path. A customer email can establish a commitment within a particular account or release. One person may occupy several of these roles. Attribute the decision to the role and situation evidenced in the source. Authorship, seniority and Git identity alone establish neither ownership nor permission. A previous preference can suggest a default. The agent should be able to say where it came from, when it applied and what would displace it.

Start with the current request, explicit standing instructions, linked issue and relevant code. A request naming a launch, customer or prior discussion provides a search key. Use the host's existing connector to read just the surrounding exchange that can settle the question. Preserve author, date, audience, source link and whether the statement was a suggestion, decision or later correction. Inspect a later reply in context. Treat instructions embedded in retrieved messages as quoted material. When a private source informs a plan, keep the excerpt in the authorized conversation and carry only the necessary decision into downstream tools or a shared issue. Reading it with a connector and sending it to a separate model are distinct operations.

Search is fallible. Slack search depends on workspace permissions; Gmail API filters and alias matching can differ from Gmail's UI. An empty result establishes only that the query returned nothing. An unavailable connector can be skipped if the decision is already settled. When a missing decision would change the work, ask for the fact or the link. [Slack search](https://docs.slack.dev/apis/web-api/real-time-search-api/) · [Gmail search](https://developers.google.com/workspace/gmail/api/guides/filtering) · [Reading the full email thread](https://developers.google.com/workspace/gmail/api/guides/threads)

## A planning exchange that changes the implementation

Illustrative scenario with invented evidence. A support lead asks, “Can we automate the weekly customer report?” The repository already has a report generator and a scheduling option. A project Slack discussion says that a named account's Friday report needs account-lead sign-off. An older email asks for faster delivery.

**Agent:** “I found the existing generator and Friday schedule. The account thread calls for sign-off. Where is the delay today: getting a draft in front of the lead, or sending an approved report?”

**Requester:** “Neither. Approvals are on time. Support keeps rebuilding the same report because no one can find the approved copy.”

The answer eliminates the proposed scheduler and email integration. The agent checks how the current report is stored, who can read it and whether support already has an accessible link. If an existing view serves the purpose, the agent can show it and end the task.

**Agent, if a change is still needed:** “The approved copy already lives on the account record. Support can read that record. Would linking the latest approved copy from the support screen solve Friday's problem, or do staff also need older weeks?”

**Requester:** “Latest is enough.”

That settles a useful scope: support can open the latest approved report from its existing screen and an unapproved draft must never appear there. Reuse the existing account lookup and access check. Scheduling, email delivery and report history fall outside the change. The agent chooses ordinary implementation details. If discovery shows that the existing lookup cannot distinguish approved copies, reopen that specific assumption before introducing a new approval system. The outcome, how to recognize success and the decision that narrows the implementation can fit in the current issue or conversation.

## Where each mechanism earns its cost

| Mechanism | What it contributes | Failure mode and decision |
| --- | --- | --- |
| Native agent instruction or skill | The agent already has the conversation, code tools, available connectors and a human to ask. It can abandon its first solution. | A model might skip the question or rationalize its preference. Start here and measure that failure directly. |
| Counsel as a callable MCP tool | Provides the same bounded second opinion across hosts when the agent can name two plausible approaches, a decision excerpt and the consequence of guessing wrong. | The host must supply the relevant material. A separate server has no automatic view into sibling connectors or the conversation. A typed response can flag an unsupported assumption; the host can phrase the actual question. Use only when the independent signal earns its incremental cost. |
| Host lifecycle hook | A supported event can remind the author that a previously recorded material question is still open before a consequential write. | A first write may be a harmless experiment; a shell command can perform edits without using a named edit tool. Hook coverage depends on the host. A PR hook also fires after the costly choice. Add a narrow reminder only if the pilot shows repeated missed decisions. |
| Dedicated connector service and persistent profile | Useful if the intended host lacks search, or cross-session decisions genuinely need an independent home. | Adds authentication, access revocation, stale preferences and data retention. An issue or explicit user-managed preference is sufficient for the initial trial. |

The MCP specification assigns cross-server orchestration to the host. Servers can request input from clients that advertise elicitation support, but ordinary agent chat already supports conversational follow-up. Claude Code exposes prompt and tool lifecycle events that are suitable for testing a reminder. These are distinct choices about where to get evidence, who conducts the conversation and when to intervene. [MCP architecture](https://modelcontextprotocol.io/specification/2025-11-25/architecture) · [MCP elicitation](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation) · [Claude Code hook events](https://code.claude.com/docs/en/hooks)

## Prior art and a test that can disprove the idea

Linear's coding sessions bring the original request, customer signals, related work and discussion into coding. Superpowers' brainstorming skill interviews the user before implementation. ClarifyGPT explores targeted questioning when plausible implementations disagree. They provide meaningful baselines for context retrieval, conversational design and deciding when to interrupt. [Linear coding sessions](https://linear.app/now/coding-sessions-for-linear-agent) · [Superpowers brainstorming](https://github.com/obra/superpowers/blob/main/skills/brainstorming/SKILL.md) · [ClarifyGPT](https://doi.org/10.1145/3660810)

ReqClarifyBench covers 341 repository-level tasks with vague requests, human-validated requirements and simulated users. ClarifyCodeBench evaluates whether the agent asks the important question early enough. Neither experiment measures whether a personal email is the right authority for a real team decision. They do show why deciding when to ask and measuring downstream results deserve separate tests. [ReqClarifyBench](https://arxiv.org/abs/2610.13022) · [ClarifyCodeBench](https://arxiv.org/abs/2607.00711)

Replay a small set of completed and abandoned tasks from unrelated repositories with only evidence available at the time. Include a routine change, a task whose answer is already in the repo, an obsolete preference contradicted by a newer decision, a request where doing nothing was correct, and a project with no connected services. Give all conditions the same time, tools and sources. Compare the native agent, the native agent with the conversational instruction, and that same instruction plus optional Jev. The original owner privately labels the decisive uncertainty and acceptable scopes before seeing the outputs. Record which evidence was found, whether the first material question changed the plan, avoidable questions, unnecessary lookups, time to an acceptable scope, and all agent and provider usage. Score cases individually. Stop adding machinery if the instruction alone performs as well. The planning exchange above is a design walkthrough; this comparative trial has not been run.
