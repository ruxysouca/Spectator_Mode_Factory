# Exposure — Stage 4 (base: copy of frozen stage 3)

HTTP backend (Python 3.12 standard library, SQLite) that tracks what each deployment runs, which
advisories it is exposed to, and which upgrades to make each day within the available slots.

Stage 3 extends Stage 2 (package ecosystems, yanks, freezes, dashboard) with release
requirements and `via` on exposures, dependency-aware plans, `as_of` history reads, and import
of stage-2 exports.

- Build, start, configuration and limitations: see `RUN.md`.
- Design: see `DESIGN.md`.
- Plan latency: the rule 4 proof is capped at 0.9 s from arrival; see "Known limitation" in
  `RUN.md` for the residual risk and burst behaviour.
- Files: `server.py` (HTTP), `service.py`, `state.py`, `store.py` (core, history and
  persistence), `vers.py` (version parsing/ordering), `deps.py` (requirements, `via`, bundles),
  `planner.py` (optimizer), `baseline.py` (reference planner), `dashboard.py` (page),
  `tests/` and `test_*.py` (tests).
