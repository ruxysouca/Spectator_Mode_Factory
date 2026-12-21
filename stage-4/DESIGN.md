# Exposure Stage 4 design v4.0

## Boundaries and planning

Alpha owns service, state, store, server, vers, deps, baseline and API tests. Beta owns optimizer, benchmark, planner and dashboard tests and dashboard. DevOps packages the independent stage-4 copy. Keep v3 dataclasses, dependency helpers, version keys and seven positional arguments identical in planner.py and baseline.py.

```python
P = tuple[str,str]
V = tuple
Req = dict[tuple[P,V],tuple[tuple[P,V|None,V|None],...]]
Deployment(criticality:int, windows:tuple[int,...], packages:dict[P,V])
Advisory(package:P, ranges:tuple[tuple[V|None,V|None],...], severity:int, likelihood:int, exploited_day:int|None)
Upgrade(deployment_id:str, package:P, version:V)
def plan(day:int, slots:int, deployments:dict[str,Deployment], releases:dict[P,tuple[V,...]], advisories:dict[str,Advisory], fix_by:dict[tuple[str,str],int], requires:Req) -> list[Upgrade]: ...
```

Alpha passes unfrozen deployments, ascending unyanked targets, requirements including yanked installed versions, and all nonwithdrawn advisories with latest ranges and severity. fix_by contains precisely open pairs on those deployments unaccepted on the requested plan day, including severity zero. Evaluate expiry at requested day even if it advances the clock. Keep full internal exposure state. Beta seeds candidates and closure exclusively from fix_by. For a running version inside an advisory absent from this deployment's fix_by, treat existing risk as accepted, avoiding a false newly opened cost. The interface omits future expiry forecasts. Acceptance never blocks a dependency upgrade.

Keep shared slots, window checks, simultaneous incident-edge validation and exact bundle closure for unaccepted pairs when under capacity. Baseline skips accepted seeds in both walks. Preserve request-local search memo and independent validation. Failed upgrades need no synthetic writes. Plan history never changes running state or suppresses later retries of outstanding risk. Dashboard keeps all rows, fields, ordering and exploited → overdue → open precedence.

## Write semantics

Check bearer, role, path visibility, strict recursive body and key, caller-scoped replay, stale time, then state. Unknown advisory path gives 404 before validation. Feed amendments require day plus ranges and/or severity per original ecosystem. Withdrawal accepts only day. Flag since defaults to day and must be an integer in [0,day]. Use 422 validation_failed for malformed data. Reject all three on withdrawn advisories with 409 withdrawn. For competing flag errors choose 409 before_publication before already_exploited. Successful feed changes return 200 advisory including current fields, amended_day and withdrawn_day nullable, exploited_day equal to effective since.

POST /acceptances permits ops or team. Require deployment_id, advisory_id, day and integer until ≥ day. After stale check return 404 not_found for missing/foreign deployment, then 409 not_exposed for absent open pair including unknown advisory. Return 201 acceptance with both IDs, from=day and until. Keep inclusive intervals by pair even across closure and reopening. Sorted starts plus prefix maximum until give accepted_until at t if that maximum ≥ t, else null. Never extend earlier reads with a later acceptance.

All new writes require keys. Preserve exact replay of successful and refused requests before stale checks. Only fresh successful writes advance H=max(H,day). Reject scans below max(0,H−14,scan_floor), other writes below H, with 409 stale_time. Validate release existence at receipt, including yanked releases. Return current deployment after insertion, last_scan_day the greatest scan day. These are interpretations of inherited scan semantics.

## Two time axes

Assign each committed mutation a monotonic sequence s and knowledge day K equal to the running maximum request day through s. Store events in acceptance order. For read day t and knowledge cutoff k, include exactly events with K ≤ k, then evaluate effective moments (day,s) through end of t. This prefix excludes even a backdated scan arriving after H crossed k. Default k=H and t=H. An exploit flag has knowledge day of receipt and effective day since. Keep current authorization regardless of k.

```python
def read_days(as_of:str|None, known:str|None, high:int, as_floor:int, known_floor:int) -> tuple[int,int]: ...
def accepted_until(dep:str, aid:str, t:int) -> int|None: ...
def summary_at(t:int, k:int) -> dict[str,int]: ...
def page_at(t:int, k:int, team_id:str|None, deployment_id:str|None, ecosystem:str|None, after:tuple[str,str]|None, limit:int) -> tuple[list[dict],bool]: ...
```

These are Alpha-internal contracts. Preserve auth, visibility and inherited filters. Validate limit and after before as_of, then known. Require decimal as_floor ≤ t ≤ H and explicit as_of for known, max(t,known_floor) ≤ k ≤ H, else 422. Only exposures and summary define known. Deployment as_of uses latest knowledge, historical configuration and latest effective scan through t.

Merge scan moments with publication, amendment and withdrawal moments. Apply each transition even within one day. Exposure starts on false→true, persists across true→true and closes on true→false. Withdrawal ends coverage permanently. Compute fix_by from opening day and severity at t using §9. Exploited iff flag visible and since ≤ t. Always emit accepted_until. Accepted pairs count toward open and exploited_open, contribute zero risk and never count overdue. Otherwise overdue iff t > fix_by. Weight uses historical criticality × severity × exploitation and overdue multipliers.

## Incremental indexes

Keep current indexes and immutable scan snapshots including exact spelling and via. Recompute via once per changed inventory. Store advisory revisions and deployment configuration separately. On late scan, start from that deployment immediately before insertion and replay only its affected suffix through H, at most 15 calendar days. Include intervening advisory transitions. Continue beyond the next scan if opening days still differ. Never revalidate historical acceptances, plans or replay responses against corrected history. Advisory edits touch one advisory across deployments. A backdated flag changes risk and exploited counts from since without changing coverage.

Maintain per-deployment sorted active IDs and compact opening-day indices by effective revision. Retain prior revisions indexed by K only where late scans changed them. Share unchanged blocks, coalesce same (day,K) only after processing all transitions. Use bitsets for membership and ecosystem filtering, sparse opening-day overrides or compressed changed blocks. Two 16-bit indices per active pair × 180k × 180 cost about 130 MB before overhead. Avoid multiplying full snapshots by knowledge days. For scans, knowledge differences for day t stop after t+14. Check flags separately since their lag is unbounded. Bisect revisions and render only limit+1 matches. Bound page caches by bytes and include authorization scope, t, k, filters, cursor and generation.

Maintain exact summary breakpoints at changes, fix_by+1 and until+1, skipping empty day spans. Update by subtracting old affected contributions and adding corrected ones. Coalesce each K's corrections into fleet totals over effective intervals. Keep immutable summary breakpoint versions per K with shared unchanged prefixes or sparse deltas. Backdated flags update just the affected advisory's historical contribution across deployments, using then-current severity, acceptance and criticality. Preserve earlier K totals. No full fleet replay per read. Handle same-day writes by invalidating affected current caches.

## Durability and acceptance

Serialize mutations with SQLite WAL FULL. Commit event and replay record atomically before responding. Version 4 export retains ordered events, reset, replay records, high-water mark, floors and validated projection under the existing digest. Derive K during replay. Validate original format and projection before migration in isolation, then atomically replace state. On v3 import preserve its as_of floor, set scan_floor and known_floor to imported H. Thus earlier as_of remains available subject to its inherited floor. Preserve earlier supported formats and their original restrictions. Default amendments, withdrawals and acceptances empty. Preserve old response bytes exactly. Persist floors across restart and v4 transfer without raising them again. Reset clears all floors and histories.

QA compares corrected and prefix reads against independent replay, including H=20 then scan day 6, rejected day 5, same-day close/reopen, severity deadline movement, withdrawal, backdated flags, overlapping acceptances, day-zero expiry, failed upgrades, v3 floors and crash recovery. Measure cold and warm 50-way reads with distinct cutoffs at 180k exposures, dense corrections, planning, export and peak RSS under 2 vCPU/3 GiB. Normal requests must stay below 1 s, reset/import below 10 s. Compare paired quarter loss against adapted baseline. Exact bundle search and heavy correction histories remain performance risks until measured. Verify dashboard, frozen trees and isolated official harness on the exact candidate.

## v4.1 — Ranking unreported upgrades

The seven planner arguments stay unchanged. For each deployment, the service finds the latest plan listing it in [day−7, day−1]. Include its ID in `releases.unreported: set[str]` only if such a plan exists and every package it listed for that deployment is still installed at a strictly older version by ecosystem order in the latest corrected inventory. Any missing, equivalent or newer package disqualifies it. The optimizer defaults the set to empty and scales qualifying deployments’ ranking scores by 0.3. Eligibility, rule 4 closure, baseline behavior and exact replay remain unchanged.
