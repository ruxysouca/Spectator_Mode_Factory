# Exposure Stage 2 design v2.0

## Boundaries

Extend only the independent stage-2 copy. Keep Python 3.12 stdlib, SQLite WAL FULL, serialized state access, indexed exposure pages and incremental summary. Alpha publishes vers.py first and owns state, service, server, store, baseline and API/version tests. Beta owns optimizer, dashboard and their tests/benchmark. DevOps packages the entire folder including dashboard.py. QA verifies the integrated revision in isolation.

## Identity and ordering

Use P = tuple[str,str] (ecosystem,name) everywhere. Default only omitted ecosystem to plain. V = tuple, hashable and ordered within one ecosystem. Alpha exports vers.parse(ecosystem:str,text:str) -> V and compare(ecosystem:str,left:str,right:str) -> int returning -1/0/1 for texts. Raise ValueError on invalid input. Full-match ASCII grammar, 1–64 chars, ordinary numbers 0 or nonzero-leading up to nine digits. Key equality means same version. Use keys for sets, sorting, duplicate detection, strictly increasing bounds and half-open membership. Never reconstruct text from a key.

- plain uses three numeric components.
- wren uses (major,minor,patch,is_final,identifiers). Split off optional +build then split at first hyphen. Both lists require nonempty dot-separated ASCII alphanumeric/hyphen identifiers. Ignore validated build, allowing digit strings there. Tag prerelease identifiers (0,string) or (1,number) for all digits, so numeric sorts newer. Tuple prefixes sort first, final sorts last.
- heron uses (epoch default 0, release padded to five numbers, suffix rank, suffix number default 0). Require one to five release components and at most one suffix. Order .dev, a, b, rc, absent, .post.
- crane uses (epoch default 0, upstream key, revision key default parsed "0"). Upstream begins with a digit. Both parts nonempty, restricted to ASCII letters, digits, dot, plus and tilde. Alternate nondigits and digits starting with possibly empty nondigits. Encode each pair as (character ranks ending with END, integer). Rank tilde < END < ASCII letters < dot < plus. Empty digits mean zero, allow leading zeros up to nine digits. Append an explicit terminal ((END,),0) pair so 1~ sorts before 1, and 1a equals 1a0. Normalize standalone zero revision consistently.

## Planner contract

Both planner.py and independent baseline.py expose matching frozen dataclasses and the same pure function. Alpha instantiates via the selected module.

```python
P = tuple[str,str]
V = tuple
Deployment(criticality:int, windows:tuple[int,...], packages:dict[P,V])
Advisory(package:P, ranges:tuple[tuple[V|None,V|None],...], severity:int, likelihood:int, exploited_day:int|None)
Upgrade(deployment_id:str, package:P, version:V)
def plan(day:int, slots:int, deployments:dict[str,Deployment], releases:dict[P,tuple[V,...]], advisories:dict[str,Advisory], fix_by:dict[tuple[str,str],int]) -> list[Upgrade]: ...
```

Alpha omits frozen deployments and their fix_by pairs for the requested day, supplies all advisories and ascending unyanked release keys only. Missing release list means empty. Running keys may be yanked. Keep all other deployments and check windows inside both planners. Alpha maps (P,V) to original release spelling for output and event storage.

Count distinct (P,V) for nonplain plus each plain upgrade. Track used (deployment,P) separately. Baseline walks descending current weight then ascending deployment and advisory IDs, taking the oldest newer closing target that fits. Continue after capacity for already paid targets. Beta scores a shared target by aggregate avoided loss across eligible pairs minus newly introduced risk. Include deadlines and next window. Recompute marginal gains only for affected packages, retain best assignment among selected targets, and fill remaining capacity even for zero or negative gain when a closer remains. Use sorted release indices and merged range intervals, bound scoring work without dropping eligibility. Alpha independently validates windows, freezes, release availability, strict increase, uniqueness, slot cost and any remaining closer if under capacity. Fall back to baseline on failure.

## API and recovery

Emit ecosystem beside every package, sort inventory by P, retain published ranges and latest scan spelling even across equivalent rescans. Preserve continuous deadlines. Filter ecosystem before cursor pagination and limit+1. Invalid ecosystem returns 422. Preserve auth, permission, path, strict body/key, caller replay, stale day, then state order. Feed yanks use equivalent release lookup, 409 unknown_release or already_yanked, else 200 original release spelling and yank day. Scans still accept it. Ops or owning team freezes require day ≤ from ≤ until, return 404 for unknown or foreign body ID after stale check, else 201. Union inclusive intervals for eligibility. Both operations advance day on fresh success and persist replay including state refusals.

Commit event and replay together before response. Export exposure-state version 2 with existing canonical digest, reset, events including yanks/freezes, idempotency, highest_day and exposures. Check original digest and schema before migration. Convert v1 release/advisory fields, scan [name,text] and upgrade [id,name,text] to explicit plain records, adding ecosystem before name in arrays. Compare restored exposure rows against v1 rows enriched with plain. Preserve every original replay row including request identity, status and response bytes. Rebuild isolated state by applying events including stored plans without replanning, validate day and exposures, then atomically replace SQLite and swap memory. Invalid import returns 422 unchanged. Reset clears all indexes and histories.

## Dashboard and checks

Beta dashboard.page() -> str, Alpha serves public GET /dashboard as UTF-8 text/html. Inline CSS/JS only. Use labeled dashboard-token, dashboard-open, dashboard-refresh, dashboard-error and exposures-ecosystem select (empty plus four names) as data-testid values. Keep token in memory. Gate on ops summary, fetch matching exposures with limit=50, discard stale asynchronous results. Clear fleet before authentication and on failure. Refresh retains token/filter. Show summary-{day,open-exposures,overdue,exploited-open,risk} as plain integers. Only ordered rows directly under exposures, IDs exposure-{deployment_id}/{advisory_id} with -package (ecosystem space name), -version, -due and -state children. State priority exploited, overdue, open. Use textContent, responsive layout, visible focus, accessible loading/error/empty states outside rows.

Verify aliases across writes, mixed ecosystems, shared upgrades exceeding slot count, inclusive freezes, yanked scans, v1 retry after v2 restart, SIGKILL and dashboard auth races. Adapt copied exact response assertions for required ecosystem fields while preserving legacy replay expectations. Measure 180k exposures, 50 in flight, subsecond normal requests, and loss against the adapted baseline on identical quarters. QA runs official workloads sequentially.
