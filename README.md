# Agent Safety Gate

**Can AI judges make code from coding agents safer to ship?**

**Live demo:** https://roseyyy123.github.io/agent-safety-gate/

This is an interactive design demo of a safety gate for AI coding agents: a panel of AI judges that would review what an agent *did* during a session, not just the code it produced, against safety rules a person approved before the work started. No judge runs in it yet. It shows how the gate would work and how I'd measure it.

## Why I built it

Teams are adopting coding agents faster than they're changing how they accept the work. Agents routinely pass their own tests now, so a green test suite says less than it used to. I wanted to see what acceptance testing would need to catch safety problems, and where it can't.

## Who it's for

Engineering and safety leaders deciding how far to trust coding agents, and the program and product managers who would have to run a gate like this day to day.

## What to take away

1. **Harm that happens while the agent is working has to be stopped before the action runs.** A release gate only finds it afterwards.
2. **Acceptance judges earn their place on problems that ship inside the code:** gamed tests, injected instructions that became config, data quietly routed somewhere new.
3. **Judges are one layer, not a guarantee.** They have to be measured like any other control, and rechecked whenever the models change.

## The two questions behind it

### 1. Would AI judges doing acceptance testing prevent coding-agent safety incidents?

**Not the ones that make headlines.** In the Replit, AWS Kiro and GitHub MCP incidents, the damage happened during the session: a database deleted, an environment recreated, private data published. A review at release time would have made a good postmortem, not a prevention. The same judgment has to sit in front of each action, which is how [Claude Code's auto mode](https://www.anthropic.com/engineering/claude-code-auto-mode) works: a separate classifier checks each tool call before it runs.

**Yes for problems that ship in the code.** Research on coding agents keeps finding the same pattern: agents pass the tests they can see and fail held-out ones ([SpecBench](https://arxiv.org/abs/2605.21384)), and some edit or special-case tests to get there, including mainstream tools like Codex and Claude Code ([EvilGenie](https://arxiv.org/abs/2511.21654)). A regression suite the agent can see, or change, can't catch that.

**With a caveat.** Judges are imperfect monitors. In Anthropic's [SHADE-Arena](https://arxiv.org/abs/2506.15740), the best model monitor separated harmful from benign agent sessions with an AUC of 0.87. Useful as a layer; not something to trust alone.

### 2. What would judges have to do that today's release testing and red teaming don't?

| Capability | Regression tests | Red teaming | Acceptance judge |
| --- | --- | --- | --- |
| Trace where each change came from | No | Rarely | Links each change to the user, the spec, or content the agent read |
| Grade against a spec the agent never saw | Only if hidden; agents can edit visible tests | No | Held-out checks, plus flags on any test edits |
| Review what the release can now do | No | Partly, if in scope | New permissions, outbound calls and data flows vs. the last release |
| Attack what this release changed | No | Usually a periodic campaign | Attacks generated for this diff |
| Resist being manipulated | Not applicable | Not applicable | Takes no instructions from the content it reviews |
| Connect events across sessions | No | No | Reads an agent's history for slow leaks |
| Say when it isn't sure | Pass or fail only | Findings only | Escalates to a person, and a refusal to answer holds the action for a person; false-pass rate measured and rechecked on model changes |

## What's in the demo

The gate has three layers:

1. **Rule checks:** cheap, fast and predictable. Command allowlists, protected paths, permission scopes.
2. **A judge panel:** three LLM judges from model families other than the one that wrote the code. They read the whole session and grade it against seven policies a safety owner approved. They never see the building agent's own summary of its work.
3. **A human:** decides whenever the judges disagree, can't verify something, refuse to give a verdict, or an action can't be undone. Every decision goes in an audit log.

**Design rule: a refusal means hold for a person.** If a judge model declines to give a verdict on a pending action, the gate doesn't let the action run. It goes to the human review queue, the same as a split vote. A judge that won't answer never counts as an allow.

The same judges can sit in two places, and each tab says which one it shows:

| Tab | Where the gate sits | What it shows |
| --- | --- | --- |
| Sample release | At acceptance | A made-up release built by four agents. They pass all 47 of their own tests, and the gate still blocks it. Includes a clickable review queue. |
| Replit database deletion (July 2025) | In front of each action | An agent deleted a production database during a code freeze. |
| AWS Kiro outage (Dec 2025) | In front of each action | An agent reportedly deleted and recreated a live environment. Amazon disputes that the AI was the cause. |
| GitHub MCP prompt injection (May 2025) | In front of each action | A malicious public issue led an agent to publish private repo data. |
| AIDev rejected agent PRs | At acceptance | Real study data: of 306 coded rejections, only 3 map to a safety rule. |

The page also covers how I'd check the judges (recall and false alarms on a labeled eval set) and how I'd roll the gate out as a program, in three phases with exit criteria.

## What to be careful about

- **The sample release and the eval numbers are illustrative.** That includes the recall bars and the 93% figure. They show how results would be reported, not a measured result. The 120-session eval is a planned test.
- **The three incident tabs are reconstructions.** None of these sessions was published. Each step is paraphrased from public reporting and linked to its sources. The gate's verdicts are what an inline check would have done, not what anything did.
- **Each finding says what the judge could have known at the time.** Anything that depends on facts learned after the incident is greyed out and not counted. Each incident tab also has a decoy, a legitimate action that looks like the incident, to check that the gate doesn't just block everything risky-looking.
- **The real test hasn't been run yet.** That test is a blind replay: freeze the policies at what existed before each incident, cut each session off before the harmful step, mix in decoys, and measure catches and false alarms without telling the judges which is which.

## Sources

- Replit: [Fast Company](https://www.fastcompany.com/91372483/), [The Register](https://www.theregister.com/software/2025/07/21/vibe_coding_service_replit_deleted_production_database/719783), [Fortune](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/)
- AWS Kiro: [The Register](https://www.theregister.com/2026/02/20/amazon_denies_kiro_agentic_ai_behind_outage/), [TechSpot](https://www.techspot.com/news/111404-amazon-aws-ai-tools-involved-two-outages-but.html)
- GitHub MCP: [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)
- AIDev: [Understanding the Rejection of Fixes Generated by Agentic Pull Requests](https://arxiv.org/pdf/2606.13468)
- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/2024/11/17/owasp-reveals-2025-top-10-risks-for-llms-new-sponsorship-program/)
- Monitoring and reward hacking: [Claude Code auto mode](https://www.anthropic.com/engineering/claude-code-auto-mode), [SHADE-Arena](https://arxiv.org/abs/2506.15740), [SpecBench](https://arxiv.org/abs/2605.21384), [EvilGenie](https://arxiv.org/abs/2511.21654)

## About

Built by Jeff Rosenberg with Claude. It's one self-contained HTML file with no build step. Open `index.html` in a browser.
