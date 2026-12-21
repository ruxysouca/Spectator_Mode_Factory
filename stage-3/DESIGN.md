# Exposure Stage 3 design v3.0

## Ownership and interface

Keep the independent Python 3.12 service, SQLite WAL FULL and serialized commit before response. Alpha owns service, state, store, server, vers, deps, baseline and API/version/dependency tests. Beta owns optimizer, benchmark, planner tests and unchanged dashboard with regression tests. DevOps packages from stage-3 alone. Alpha publishes deps.py first. Both planner modules keep identical frozen v2 dataclasses and append one argument.

```python
P = tuple[str,str]
V = tuple
Req = dict[tuple[P,V],tuple[tuple[P,V|None,V|None],...]]
Run = dict[P,V]
Rel = dict[P,tuple[V,...]]
Deployment(criticality:int, windows:tuple[int,...], packages:Run)
Advisory(package:P, ranges:tuple[tuple[V|None,V|None],...], severity:int, likelihood:int, exploited_day:int|None)
Upgrade(deployment_id:str, package:P, version:V)
def plan(day:int, slots:int, deployments:dict[str,Deployment], releases:Rel, advisories:dict[str,Advisory], fix_by:dict[tuple[str,str],int], requires:Req) -> list[Upgrade]: ...
# deps.py, pure functions
def via(running:Run, requires:Req) -> dict[P,tuple[str,...]]: ...
def valid(running:Run, changes:Run, requires:Req) -> bool: ...
def bundle(running:Run, chosen:Run, package:P, targets:tuple[V,...], releases:Rel, requires:Req, paid:set[tuple[P,V]], remaining:int) -> Run|None: ...
```

All inputs read-only. P is (ecosystem,name), V the vers.parse key. Keep v2 frozen-deployment and fix_by exclusions, all advisories, ascending unyanked targets and original release spelling on output. Req covers all releases including yanked running versions, default empty tuple. Its triples are required P, inclusive lower, exclusive upper. Alpha validates optional requires as 0–10 distinct non-self names, exact package/range objects, both nullable bounds required, same ecosystem implicit. Permit unpublished targets. Preserve input order and spelling, always return requires including [] on new release responses. Keep original request identity for retries.

## Dependency graph

Scans can report inconsistent dependencies. On each replacement scan rebuild only that deployment's directed graph using running versions. Include edges to installed packages even when their versions violate ranges. Traverse from each zero-indegree root including itself with a visited set. Append root names in lexical order once per node. Unreached cycles get empty lists. Cost O(roots × (nodes + edges)) for at most 30 nodes and 300 edges. Store via once per inventory, join on exposure reads, invalidate affected page caches even when only a parent changed. Preserve opening and deadline while exposure persists.

## Simultaneous upgrades

Alpha checks deployment eligibility, installed package, unique pair, strict increase, target availability and slot cost. Each plain upgrade costs one, each distinct nonplain (P,V) costs one globally. Group by deployment. valid overlays changes on running and checks every final outgoing edge whose source or destination changed. Missing required targets fail for changed sources. Ignore unrelated existing violations. Removed old edges impose no constraints.

bundle returns minimum-count additional changes for one deployment closing a specified exposure, or None. chosen fixes prior upgrades there. targets are ascending newer available closing keys for an unchosen package. paid holds global nonplain keys already charged. remaining counts unused slots. Search by increasing number of additions, trying each target. Overlay tentative choices and find a violated incident edge. If its source is fixed, its destination must upgrade into range. If destination is fixed, its unchanged source must upgrade to a release dropping or satisfying that edge. Missing destination or two fixed incompatible endpoints kills the branch. Branch over all newer available versions of the forced package compatible with fixed neighbors. Never install, downgrade or revise fixed choices. Validate cycles together. This is complete because every unresolved violation forces its unchanged endpoint to change. Return on first valid solution at minimum depth.

Use the smallest forced domain first, pre-index reverse edges, intersect ranges by bisect, charge zero for paid keys, prune by forced count and minimum additional cost. Memoize failed states within fixed budget/context. Depth ≤30, worst case exponential in interacting version choices. No unconditional subsecond guarantee follows from these limits. Bound optional ranking work only. Never treat a search timeout as proof of infeasibility.

Alpha baseline walks descending weight then deployment/advisory IDs, adding oldest legal single closers, repeating successful walks. After a dry walk use the first feasible minimum bundle and repeat. Continue zero-cost additions even at capacity for baseline. Beta retains the dependency-free fast path, ranks feasible groups by aggregate loss avoided net of newly opened risk across all changed packages per marginal slot, and rechecks overlaps. Finish with exact closure while under capacity, including nonpositive gains. Alpha validates the final plan independently. With spare slots search unchosen exposed pairs for any feasible addition using all closing targets, including support packages with no exposure. Any witness invalidates underfill. Fall back to baseline on invalid optimizer output.

## History and recovery

Keep current indexed reads. On accepted events record immutable per-deployment inventory/last scan/via and configuration revisions, replacing same-day entries after applying each transition. Track actual open/close/reopen events even within one day. For historical pages keep sorted active advisory IDs and aligned opening days per changed deployment at day end, sharing unchanged snapshots. Use compact integer ID arrays and day indices into exact day values. At 180k × 180 rows, two uint16 indices take about 130 MB before indexes. Assign stable IDs and retain lexical order separately. Bisect revisions at query day, apply visibility, filters and exclusive cursor, render only limit+1 matches. Derive deadlines from opening and severity, exploited from exploited_day ≤ query day, overdue from day > deadline.

Record aggregate summary breakpoints after each changed day and at crossed fix_by+1 transitions before applying later events, including gaps. Coalesce equal-day updates. Bisect and substitute requested day. Avoid fleet replay per request or iteration over unbounded day gaps. Authenticate and authorize first, enforce path visibility and inherited filters, validate limit and after before as_of. Absent means current. Require decimal day within inclusive history floor and high-water day, else 422. Preserve team visibility and current token checks.

Version 3 export retains the digested event log, reset, replay records, high-water day and exposure projection plus history floor. Persist floor atomically with replacement and rebuild derived indexes by ordered event replay on restart/import. Validate legacy digest/schema and compare legacy projections without via. Default older releases to no requirements. Stage 2 import sets floor to exported high-water day permanently across restart and v3 transfer. Retain v1 plain migration, using floor zero when reconstructible. Preserve completed responses and request identities exactly. Reset clears history and floor. Validate isolated state before swapping.

## Acceptance

Check missing and broken edges, diamonds, cycles, yanked sources, shared free targets, two versus three slots, same-day reopen, skipped overdue days, historical spelling and via, imported floor, exact retries and SIGKILL. Compare small bundles with exhaustive enumeration. Measure dense 50-way reads and dependency-heavy planning under 1 s, reset/import under 10 s, memory below 3 GiB and paired loss against baseline. QA checks dashboard and runs the unmodified isolated harness on the exact integrated SHA. Verify frozen trees and root unchanged.
