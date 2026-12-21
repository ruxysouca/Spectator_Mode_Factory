# Exposure Stage 1 design v1

**Runtime.** DevOps pins Python 3.12 slim, standard library only. Run `python -u server.py` from stage-1, bind 0.0.0.0 on integer PORT (default 8080). Mount /data for replacement containers. Without a mount the same container retains its writable layer across restarts. Alpha uses ThreadingHTTPServer with backlog 128, one process, one lock covering state-dependent checks through commit and response capture. Read raw bytes and write responses outside lock. Health ready after recovery.

**Contract.** Beta owns planner.py, test_planner.py and bench_planner.py. Alpha owns server.py, core/storage and all other application modules. No shared types file. Beta exports frozen dataclasses below, positional fields in shown order. Alpha imports from planner and builds read-only inputs. V = tuple[int,int,int] in numeric order.

```python
Deployment(criticality:int, windows:tuple[int,...], packages:dict[str,V])
Advisory(package:str, ranges:tuple[tuple[V|None,V|None],...], severity:int, likelihood:int, exploited_day:int|None)
Upgrade(deployment_id:str, package:str, version:V)
def plan(day:int, slots:int, deployments:dict[str,Deployment], releases:dict[str,tuple[V,...]], advisories:dict[str,Advisory], fix_by:dict[tuple[str,str],int]) -> list[Upgrade]: ...
```

Maps keyed by respective ID, releases by package ascending regardless of publication order, fix_by by (deployment_id,advisory_id) for all open pairs. Alpha renders dotted versions. Beta publishes interface first. QA uses separate HTTP tests.

**State.** SQLite /data/exposure.db, WAL, synchronous FULL, single serialized connection (check_same_thread=False). Commit mutations, day and replay status/body atomically before responding. Keep indexed current state plus history of accepted events and replay records. Export a versioned compressed consistent snapshot including retired tokens and refusals, with integrity digest. Validate structure, digest and invariants in isolation before atomic replacement. Reset also clears histories and keys.

**Ordering.** Authenticate → authorize → path visibility → strict recursive validation including key → replay → stale → business checks. Scope keys by stable role/team identity, compare path and canonical JSON preserving array order. Cache refusals reaching replay lookup, never overwrite on conflicts. Only fresh successful 200/201 writes advance day, including plans and rotations. Tokens require day, token and exactly one selector, role equal to feed or scanner, or team_id (world_1.py:245 and stage_1/test_sample.py). Return selector and day only.

**Exposures.** Diff affected pairs on publication or replacement scan. Unreleased packages cannot be running. Preserve opening and deadline across affected versions, reopen fresh after closure. Plans never mutate inventory. Changes apply prospectively. Compute overdue strictly after deadline at high-water day and use current criticality and exploitation. Filter visibility before exclusive lexicographic tuple cursor, fetch limit+1. Cursor IDs need only be syntactically valid.

**Optimization.** For each eligible running pair consider every newer release closing any open advisory. Maximize total weight closed minus newly opened risk, including deadlines through next window. Rank one winner per pair globally, break ties deterministically by IDs/package/version. Fill to slots even with zero or negative gain while closers remain. Use package-local sorted release boundaries and merged advisory intervals with difference arrays for score and closure count to avoid release × advisory scans per deployment. Compare exact cumulative loss against §14 on identical synthetic quarters, test concentrated worst case and 50-way latency, replay races, SIGKILL and export/import equivalence.
