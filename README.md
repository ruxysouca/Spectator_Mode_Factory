# Spectator Mode - Autonomous Factory

* **Team:** Spectator Mode
* **Track:** Exposure
* **Stages Delivered:** 1, 2, 3 and 4
* **Video presentation:** [Watch on YouTube](https://youtu.be/ymO8zx9yeGI)

This repository contains a service built by our team of six AI agents working together in one BAND room: the Coordinator, the Architect, the Alpha Builder, the Beta Builder, the QA Inspector and the DevOps Engineer.

We sent one task per stage. The only other human input was a message to resume work after a provider quota outage in Stage 2, explained in [FACTORY.md](FACTORY.md#challenges-and-lessons-learned).

## Team

*Event:* Dark Factory Hackathon 2026

| Team Member | GitHub |
| --- | --- |
| Ruxandra Souca | [@ruxysouca](https://github.com/ruxysouca) |
| Paul Antofe | [@paulantofe](https://github.com/paulantofe) |

## What the service does

Exposure tracks which software an organization's deployments run, which published security advisories affect them, and which upgrades to make each day in the available maintenance time.

| Stage | What it adds | Accepted commit |
| --- | --- | --- |
| [1](stage-1/) | Core API: deployments, advisories, exposures and daily upgrade plans | `a4e07b36` |
| [2](stage-2/) | Package ecosystems, yanked releases, deployment freezes and the web dashboard | `9aa16bc9` |
| [3](stage-3/) | Dependencies between packages and reading past states | `decd92b4` |
| [4](stage-4/) | Advisory changes, late scans, accepted risks and failed upgrades | `e61a1d8a` |

Each stage builds on the previous one, and its folder was not changed after acceptance.

## Run it

You only need Docker. To start the final version:

```sh
cd stage-4
docker build -t exposure-s4 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-s4-data:/data exposure-s4
```

Then open <http://localhost:8080/dashboard>. Each stage has its own instructions and known limitations in its `RUN.md`.

## The Factory

The project shifts the focus from prompt engineering to building a team with clear roles and boundaries. Our approach is built around entry-level AI subscriptions, with a small amount of paid additional usage (about $29 for this run):
* GitHub Copilot Pro
* Claude Pro
* ChatGPT Plus

> *Note:* In order to speed up the process by avoiding the downtime from usage-limit windows, we are splitting the agents across two Claude Pro subscriptions, referenced as Claude #1 and Claude #2.

### Roles

* ***Coordinator (`GH Copilot - Sonnet 5.5 Medium`):*** Acts as the bridge between the human and the AI team - takes incoming requests, assigns tasks to the other agents, collects finished results, and delivers concise progress summaries.
* ***Architect (`Codex - GPT Astra 6.3 Medium`):*** Takes the high-level goal and designs the technical blueprint - choosing the tech stack, structure, and approach so everyone else has a clear spec to follow.
* ***Builder Alpha (`Claude #1 - Sonnet 5.5 High`):*** Focuses purely on writing, editing, and implementing isolated, end-to-end slices in parallel. This builder takes on more work because Claude #2 also runs the QA Inspector.
* ***Builder Beta (`Claude #2 - Sonnet 5.5 High`):*** Focuses purely on writing, editing, and implementing isolated, end-to-end slices in parallel.
* ***QA Inspector (`Claude #2 - Sonnet 5.5 Medium`):*** Validates the work, catches bugs, and verifies that everything runs as expected before it gets marked complete.
* ***DevOps Engineer (`GH Copilot - Sonnet 5.5 Medium`):*** Sets up environments, merges the Builders' work, and packages the app in Docker.

For the complete factory design and reproduction instructions, see [FACTORY.md](FACTORY.md).

## How to read this repository

- [FACTORY.md](FACTORY.md): how our team of agents works, what it costs, and what we learned.
- [mandates/](mandates/): the instructions given to each agent.
- `stage-1/` to `stage-4/`: the service at each stage, with its code, tests, `RUN.md` (how to run it) and `DESIGN.md` (the Architect's design).
- [room.json](room.json): the full record of the BAND room.
- [usage.json](usage.json): token usage for the Claude Code and Codex agents. The Copilot agents' usage is in [FACTORY.md](FACTORY.md#execution-time-and-model-usage).

