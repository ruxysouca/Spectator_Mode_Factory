# FACTORY.md — Spectator Mode

Spectator Mode is a six-seat autonomous software factory run in one Band room. One dispatch message
(the task and the spec) is the only human input per stage. The seats plan, build, integrate, verify
and report on their own. This document describes how to stand it up and what it cost.

## Seats

| Seat | Machine | Owns |
|---|---|---|
| The Coordinator | A | Decomposition, assignments, ownership of every writable path, integration order, stage state, final acceptance and report. Writes no application code and never overrides QA. |
| The Architect | B | Technical design, interfaces, trade-offs. Read-only: its design text is committed verbatim by DevOps. |
| The Alpha Builder | A | The largest implementation slice (service core, persistence, API). |
| The Beta Builder | B | An independent slice with a clean interface to the core (the optimizing component). |
| The QA Inspector | B | Independent verification: own contract checks, crash and concurrency tests, load shapes, the official harness in isolated mode. Sole technical verdict. |
| The DevOps Engineer | A | Repository baseline, packaging, the only writer to `main`, smoke tests, recovery. |

Each seat's standing instructions are in `mandates/<seat>.md` (generic: usable for any product).

## Setup

1. Create a Band room and add the six agents, three per machine. Each machine has its own clone of the
   result repository and of the kickoff repository. The shared Git remote is the only exchange for code.
2. Paste each mandate into the matching agent as its instructions (harness and model are the first lines
   of each mandate).
3. Dispatch one message to the Coordinator: track, authorized stage, result repository, machine layout,
   verification environment, and the paths of the guide and spec. Nothing else is sent by a human.

## Workflow per stage

1. INITIALIZING / PLANNING: the Coordinator reads only the authorized spec and sends it, complete and
   verbatim, to every seat with a per-seat assignment (task id, ownership, acceptance, evidence). In parallel:
   the Architect plans, DevOps builds the baseline and packaging, QA prepares independent criteria.
2. IMPLEMENTING: builders work on their own branches in their own worktrees, with exactly one owner per
   writable file. They post full commit SHAs.
3. INTEGRATING: DevOps merges in the order the Coordinator sets, preserving history, runs a container
   smoke test (build, health, a crash-and-restart on the same volume) and posts the merged SHA.
4. VERIFYING: one verification slot at a time. QA runs on the exact merged SHA from a fresh clone:
   the unmodified official harness (isolated mode, WSL2 Ubuntu), its own contract and crash scripts,
   concurrency and load shapes, and quality comparisons against a reference policy.
5. CORRECTING: a REJECT names the defect and the owner; the owner commits a fix, DevOps integrates,
   QA verifies the new exact SHA. A PASS never transfers to a changed SHA.
6. ACCEPTED: the Coordinator publishes one final report and freezes the stage folder.

## Design choices and what they cost

- **Single integrator.** Only DevOps writes `main`. Cost: a hop per merge; benefit: no conflicting merges
  and a linear, traceable history.
- **Independent QA with sole verdict, one verification slot.** QA wrote its own reference model from the
  spec rather than reusing the builders' tests. Cost: serial verification time; benefit: it found a real
  latency defect the builders' own tests missed (see below).
- **Read-only Architect.** Cost: DevOps transcribes the design; benefit: the design cannot drift from review.
- **Full spec in every handoff.** Long handoffs are split into numbered messages. Cost: verbose room; benefit:
  no seat ever worked from a summary.
- **Standard-library, single-process service with a durable event log.** Chosen for crash-safety and zero
  dependency risk. Cost: a global lock, so extreme parallel planning on very large state serialises.

## How the factory catches and recovers from bad work

- QA PASS on an early build was not accepted as final: a later build (with the optimizer) was re-verified.
- QA-2 rejected candidate `364b8c36` for a read endpoint exceeding the time limit under 50 parallel
  requests on a very large state (32 of 50 over 1 s, slowest 2.6 s). The Coordinator first accepted a
  caching fix proposal, then, after QA pointed out that a cache reset on each write would not survive
  interleaved writes, required incrementally maintained aggregates plus a randomized equivalence test.
  The fix (`2ea6144f`, merged as `a370c1a1`) brought the slowest to 0.07 s and was re-verified by QA.
- Every integration is smoke-tested in a container including a hard-kill restart.

## Measured results (Stage 1)

- Accepted revision: `a370c1a1cd5cfefcf6d0e3ae66bfef517f12a92a` (QA S1-QA-3: PASS).
- Official harness, isolated mode: stage 1 8/8.
- QA contract suite: 385 checks, 0 failures; 1685 acknowledged writes survived hard kills.
- Loss versus QA's reference policy over 19 simulated quarters: 55.9% lower at 90 days, 60.6% lower at the
  largest size.
- Delivery time: see the first and last message times in `room.json`. Token use and models per seat: `usage.json`.
  Machine B's seats may not be fully included in `usage.json` if its logs were not collected (see README).

## What did not work / limits

- A cache keyed on a state version was proposed first and was insufficient; replaced by incremental aggregates.
- 50 simultaneous plan requests for 50 different days on a 180,000-record state can exceed 1 s on some
  machines (0.96 s on QA's, about 1.8 s on a slower one). Accepted and documented; not realistic for the
  sequential workload.
- The Architect cannot commit; it requires a transcriber.
