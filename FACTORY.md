# Spectator Mode - Factory Documentation

This document provides an in-depth look at our **autonomous software factory** built on BAND Desktop - covering why each agent was chosen, the role it fills, and how responsibilities are divided across the team.

## Executive Summary

*Spectator Mode* explores how far a team of AI agents can go in **reliably developing software on its own**. Our factory is designed around four core objectives:

* **Autonomous Execution:** After a human dispatches a stage, the agents plan, build, integrate, test and fix the software without engineering guidance.
* **Modular, Role-Based Execution:** Mirroring a real-world engineering team to break complex tasks into manageable slices.
* **Independent Verification:** No agent approves its own code. The QA Inspector tests every release candidate and can reject it.
* **Balanced Use of Resources:** Matching each model to its role and splitting the work across subscriptions, to keep the team running within its usage limits.

**How close did we get?** The team delivered all four stages, and QA rejected three release candidates that the agents then fixed themselves. We did not fully reach our autonomy goal: a provider quota outage in Stage 2 stopped the Coordinator and the DevOps Engineer, and we had to send one message to resume the work. It contained no engineering guidance. Details are in [Challenges and Lessons Learned](#challenges-and-lessons-learned).

## Design Philosophy

The fundamental principle behind the team is a **strict separation of concerns:** each agent owns a distinct, non-overlapping workload and stays focused solely on its own domain. Keeping boundaries clear prevents agents from duplicating work, minimizes context bloat, and makes handoffs predictable.

To achieve this, the team is structured around the following roles:

### The Coordinator

The central member that connects all other agents and keeps work moving smoothly across the team.

**Responsibilities**
* **Task Intake:** Receiving incoming tasks and establishing their scope.
* **Work Decomposition & Routing:** Breaking tasks into discrete slices aligned with each role's domain (e.g., assigning blueprint design to the Architect or Git workflows to the DevOps Engineer).
* **Status Reporting:** Providing concise progress summaries to the human observer at key milestones.

> *Out of scope:* Does not design architecture, write application code, or execute deployments directly.

**LLM Model**
Since the Coordinator's job is primarily to delegate tasks to other agents, we thought that a high-reasoning model would be a waste of our tokens. So we started the prototype with the GitHub Copilot Haiku Medium.
The first run of the Exposure actually failed because of the model's limited reasoning, and since it is a central piece in our team, we decided to upgrade to a stronger model - **GitHub Copilot Sonnet 5.5 Medium**.

Check the Coordinator's mandate [here](mandates/the-coordinator.md).

> *Note:* this agent stalled after a monthly quota expiration, and no method such as enabling additional usage or restarting the agent resumed its work. We asked for help on the Discord channel, and at **ofermend**'s suggestion, we had another agent in the room (the DevOps Engineer) @mention our Coordinator saying that the limit has reset. The @mention acts solely as a **resume trigger** and **does not** provide any engineering guidance, additional requirements or implementation decisions.

### The Architect

The team member that engineers the technical approach and ensures it is a valid, implementable plan the other teammates can execute.

**Responsibilities**
* **System & Blueprint Design:** Defining the architecture, component boundaries, and data flows for each task before implementation begins.
* **Technical Specification:** Translating high-level requirements from the Coordinator into concrete, unambiguous plans for the Builders.
* **Feasibility Validation:** Reviewing proposed approaches to ensure edge cases, constraints, and dependencies are accounted for upfront.

> *Out of scope:* Does not write production application code, run QA verification, or assign tasks to the other teammates.

**LLM Model**
We consider that the approach plan is the most valuable asset a software project has, because everything is built on top of it, and no perfect code can make up for a poor blueprint. So we have chosen a strong model, capable of extended reasoning - **ChatGPT Codex GPT Astra 6.3 Medium**.

Check the Architect's mandate [here](mandates/the-architect.md).

### The Builders

The workhorses of the team. Their role is straightforward: implement the software tasks assigned by the Coordinator according to the Architect's plan. To maintain throughput, this role is split across two separate agent instances: **Builder Alpha** and **Builder Beta**.

**Responsibilities**
* **Feature Implementation:** Writing clean, functional code that strictly follows the Architect's blueprint and task specifications.
* **Bug Fixing & Refinement:** Addressing defects flagged by the QA Inspector and iterating on implementation details as needed.
* **Task Completion & Handoff:** Signaling when a slice of work is complete and ready for testing or integration.

> *Out of scope:* Does not alter architectural blueprints, set task priorities, or handle deployments directly.

**LLM Model**
Reasoning is critical for the Builders because they must translate the Architect's plans into robust software, yet they are also the highest token consumers on the team. To balance quality and efficiency, we selected **Claude Sonnet 5.5** with reasoning set to **high**.

**Cooldown Window**
The Claude Pro subscription enforces a token limit that triggers a downtime window. To speed up development and work around this bottleneck, we split the workload across two separate Claude Pro subscriptions, referenced throughout this documentation as Claude #1 and Claude #2.

Check the [Alpha mandate](mandates/the-alpha-builder.md) and [Beta mandate](mandates/the-beta-builder.md).

### The QA Inspector

The quality gatekeeper of the team. Its role is to verify that every slice of work delivered by the Builders meets the Architect's plan and is free of defects before moving forward.

**Responsibilities**
* **Verification & Testing:** Reviewing and testing implemented code against the task requirements and the Architect's blueprint.
* **Defect Reporting:** Documenting bugs, edge cases, and regressions with clear reproduction steps and routing them back through the Coordinator for the Builders to fix.
* **Acceptance Sign-Off:** Confirming that fixes resolve reported issues and approving integrated work for final acceptance.

> *Out of scope:* Does not write production feature code, redesign architectural blueprints, or manage deployment pipelines.

**LLM Model**
The QA Inspector's work is critical for project development, because its job is to detect bugs as early as possible, so the Builders can develop over functional code. Given this responsibility, we have chosen the **Claude Sonnet 5.5** with reasoning set to **medium**, in order to keep token usage moderate.

Check the QA Inspector's mandate [here](mandates/the-qa-inspector.md).

### The DevOps Engineer

The team member responsible for managing source control, automating integration pipelines, and keeping the software ready for deployment and execution.

**Responsibilities**
* **Version Control & Git Workflows:** Managing branches, merging the Builders' branches, and resolving merge conflicts.
* **CI/CD & Environment Setup:** Configuring build scripts, automated checks, and runtime environments so the integrated code can be built.
* **Release & Integration Management:** Packaging integrated changes, publishing exact versions for the QA, and monitoring automated builds or deployments for failures.

> *Out of scope:* Does not write application feature code, define architectural blueprints, or perform manual functional QA testing.

**LLM Model**
Initially started as a simple agent that restarts stalled agents, it has become a full team member which also handles the development environment, so we decided to use a strong model capable of maintaining a clean workspace for the agents - **Claude Sonnet 5.5 Medium**.

Check the DevOps Engineer's mandate [here](mandates/the-devops-engineer.md).

## Independent Verification and Defect Recovery

A big part of the team's autonomy comes from the QA Inspector role. It runs a capable model to scan all the work completed by the Builders, identify bugs and bottlenecks, and produce a detailed report with a clear verdict: `PASS` or `REJECT`. Whenever issues are found, it can require code revisions until all of the tests it runs pass.
For example, in Stage 4 the QA Inspector rejected a release candidate because historical reads took up to 5.7 s with 50 requests in flight, over the 1-second limit. The Alpha Builder fixed the defect, the DevOps Engineer merged the fix, and QA tested the new version. In QA's repeat of the failing test, the slowest summary request dropped from 3.45 s to 0.021 s.

## Reusability

A core advantage of this role-based architecture is that the entire team is **reusable**. Because responsibilities are defined strictly by domain rather than tied to a specific codebase or tech, the same five distinct roles, six agent instances - and their accompanying mandates, and model selections - can be dropped into new projects with minimal reconfiguration. Swapping out an individual agent's underlying LLM when better models become available, or spinning up additional Builders to meet higher throughput demands, requires zero changes to the rest of the team's workflow. This turns *Spectator Mode* from a one-off experiment into a repeatable blueprint for autonomous software development.

## Team Architecture Diagram 

### How a stage runs

```mermaid

flowchart LR
    P["Plan"] --> B["Build on separate branches"]
    B --> M["Merge"]
    M --> Q["QA"]
    Q -->|PASS| Z["Freeze"]
    Q -->|REJECT| F["Fix"]
    F --> M
```

### How the agents interact

```mermaid
flowchart TD
    H["Human stage dispatch"] --> C["Coordinator"]
    C --> A["Architect"]
    A --> C
    C --> B1["Alpha Builder"]
    C --> B2["Beta Builder"]
    B1 --> D["DevOps Engineer"]
    B2 --> D
    D --> G["Integrated Git revision"]
    G --> Q["QA Inspector"]
    Q -->|REJECT| C
    Q -->|PASS| C
    C --> F["Acceptance and stage freeze"]
```

## Machine Configuration

### Hardware

In order to have more computing resources and easy subscriptions split, our team runs on two separate laptops with identical specifications:
* **CPU:** AMD Ryzen 7 8840HS.
* **GPU:** Radeon 780M Graphics.
* **RAM:** 24GB DDR5.

One laptop runs Claude #1 with the Alpha Builder, along with the Coordinator and the DevOps Engineer on a GitHub Copilot Pro subscription.
The other one runs ChatGPT Plus with Codex for the Architect, and Claude #2 for the Beta Builder and the QA Inspector.

### Prerequisites

* **BAND Desktop**
* **Claude Code**
* **GitHub Copilot CLI**
* **ChatGPT Codex CLI**
* **WSL2 Ubuntu**
* **Model-provider access**
* **Git**
* **GitHub account**
* **Docker Desktop**
* **Python 3.12+**

## Execution Time and Model Usage

*21-22 December 2026, Romanian time (UTC+2).*

| Stage | Start -> Accepted | Total | Final-candidate QA | QA Rejections |
| --- | --- | --- | --- | --- |
| 1 | 09:23 -> 11:10 | 1 h 46 min | 46 min | 1 |
| 2 | 11:18 -> 14:49 | 3 h 31 min | 1 h 14 min | 0 |
| 3 | 14:52 -> 21:40 | 6 h 48 min | 3 h 16 min | 1 |
| 4 | 21:44 -> 01:19 | 3 h 35 min | 1 h 46 min | 1 |
| **Whole Run** | 09:23 -> 01:19 | 15 h 55 min | about 7 h | 3 |

The factory delivered all four stages in about 15 h 55 min, measured from the first kickoff to the final acceptance. This includes a pause of 1 h 44 min in Stage 2, caused by a provider quota outage and the time we needed to find a way to resume the agents.

Stage 3 was the longest at 6 h 48 min. QA rejected the first candidate because two request types exceeded the 1-second limit, and the fixes needed two more long verification runs.

Verification, not coding, was the main bottleneck. The QA Inspector tested one frozen version of the code at a time, so newer versions sometimes had to wait, and any later change had to be checked again. This made us slower, but it was worth it: QA's independent load tests found responses slower than the 1-second limit in Stages 1, 3 and 4, and the defects behind each rejection were fixed before acceptance. One limitation remains, documented in [stage-4/RUN.md](stage-4/RUN.md): large bursts of simultaneous plan requests for different days can still exceed 1 second.

| Agent | Runs on | Total Tokens | Output Tokens | Usage |
|  ---  |   ---   |      ---     |       ---     |  ---  |
| the-coordinator | Copilot, Sonnet 5.5 | 34.6M | 174K | 1585.7 AI credits(*) |
| the-architect | Codex, Astra 6.3 | 5.8M | 13K | about $6.38(**) |
| the-alpha-builder | Claude Code, Sonnet 5.5 | 128.7M | 761K | about $27.53(**) |
| the-beta-builder | Claude Code, Sonnet 5.5 | 80.2M | 557K | about $22.70(**)|
| the-qa-inspector | Claude Code, Sonnet 5.5 | 54M | 284K | about $21.70(**)|
| the-devops-engineer | Copilot, Sonnet 5.5 | 28.9M | 126K | 1061.4 AI credits(*) |

(*) *The AI credits came from a Copilot Pro subscription (1500 AI credits per month, of which about 780 were left when the session started), plus $18.68 of additional usage.*

(**) The dollar figure is Band's list-price estimate, not a bill.

> *Note:* The Alpha Builder doing more work is a feature we wanted to balance the subscription usage - Alpha Builder is alone on Claude #1, while Claude #2 has both the Beta Builder and QA Inspector.

## Reproducing the Factory

We ran the factory on two laptops to split the load, with three agents on each.

1. Install BAND Desktop and the other [prerequisites](#prerequisites), and sign in to Claude Code, Codex and GitHub Copilot where they are needed.
2. Create an empty Git repository for the result, and clone it on both laptops together with the challenge repository.
3. Create the six agents in BAND Desktop. The harness, model and effort are listed at the top of each file in [mandates/](./mandates/). Use the rest of the file as the agent's instructions.
4. Create one BAND room and add the six agents to it.
5. Send one message that @mentions the Coordinator, with the track, the authorized stage, the result repository, the folder paths on each laptop, and the location of the specification.
6. Wait for the Coordinator to announce that the stage is accepted and frozen, then send the same kind of message for the next stage.

> *Note:* Before starting, check that every subscription has enough usage left: running out of quota was the only thing that stopped our team.

## Challenges and Lessons Learned

* **Single-Builder Configuration**
As we just started working on this project, the team had only one developer in charge of delivering all the code implementations, running on Claude Opus 5.5 High. It seemed a reasonable decision to keep a high-effort, top model as our developer, but shortly after starting the session we noticed it was burning through tokens and kept hitting the allowed five-hour limit within minutes. This experience gave us an idea - split the developer task into two agents running on Sonnet 5.5 High, one running on each of the Claude Pro subscriptions.
This split of the developer's task significantly increased the workload size before reaching the cooldown, while keeping strong reasoning.

* **Provider Quota Interruption**
The GitHub Copilot runs on a Pro subscription providing 1500 AI credits per month. By the time the session started, only about 780 were left. We thought that the remaining credits would be enough, but it was not the case. The Coordinator and the DevOps Engineer actually used all of them, ending the entire team's work with the HTTP 402 error.
The quick fix was to enable the additional usage, which we did by setting a $20 budget, but it was not enough - The agents weren't resuming their work.
That was a big challenge we faced, we tried restarting the agents, resetting them, but nothing made them resume their work. The only way was to actually break the autonomy and prompt them to resume their work.
In order to keep everything inside the rules, we presented this problem on the Discord help channel, where a moderator (**ofermend**) proposed to prompt the Coordinator as the DevOps Engineer and tell it to resume its work. We took this proposal, implemented it, and the agents were back to work.

> *Note:* The prompt was initiated via BAND CLI under the DevOps Engineer identity, following the technical guidance provided by BAND support which explicitly confirmed that operational recovery without steering was acceptable. The message contained **no** engineering guidance, debugging assistance, additional requirements or implementation decisions.

* **Claude Session Limit**
The Claude Pro subscription has a usage limit over a five-hour window, and exceeding that limit triggers a downtime. This was a challenge because it not only delays the final result, but also could stall the entire team by not automatically resuming the agent's work after the limit resets.
The fix we found was to activate the additional usage only when the limit was close to being exhausted. So for Claude #1 we bought $5 worth of tokens (from which $1.54 were used), and for Claude #2 $10 (from which $9.01 were used).

