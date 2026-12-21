# Exposure — Stage 2

HTTP backend (Python 3.12 standard library, SQLite) that tracks what each deployment runs, which
advisories it is exposed to, and which upgrades to make each day within the available slots.

Stage 2 extends Stage 1 with package ecosystems (`plain`, `wren`, `heron`, `crane`), yanked
releases, deployment freezes, import of Stage 1 exports, and a `GET /dashboard` page.

- Build, start, configuration and limitations: see `RUN.md`.
- Design: see `DESIGN.md`.
- Files: `server.py` (HTTP), `service.py`, `state.py`, `store.py` (core and persistence),
  `vers.py` (version parsing/ordering), `planner.py` (optimizer), `baseline.py` (reference
  planner), `dashboard.py` (page), `tests/` and `test_*.py` (tests).
