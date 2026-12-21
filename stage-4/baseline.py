"""The starting policy (§14 of stage 1, as adapted in stages 2 and 3) behind the planner interface.

Used by the service when `planner.py` is missing, raises, or returns a plan that breaks rules
3 and 4 of §1. It declares the same types and `plan` signature as `planner.py`.

Inputs (all read-only):
  deployments  {deployment_id: Deployment(criticality, windows, packages)}; deployments frozen on
               the day are not passed
               packages: {(ecosystem, package): version key}
  releases     {(ecosystem, package): ascending tuple of version keys}, yanked releases removed
  advisories   {advisory_id: Advisory(package, ranges, severity, likelihood, exploited_day)}
               package: (ecosystem, package); ranges: ((introduced key|None, fixed key|None), ...)
  fix_by       {(deployment_id, advisory_id): fix-by day} for every open exposure not frozen
  requires     {(package, version key): ((required package, introduced key|None, fixed key|None),
               ...)} for every release; a release missing from it requires nothing
Output: [Upgrade(deployment_id, (ecosystem, package), version key)]; the service maps the key
back to the release as it was released.
"""
from __future__ import annotations

import bisect
import time
from dataclasses import dataclass

from deps import Context, SearchLimit, bundle

WORK_SECONDS = 0.6          # past this, only the walks that cost nothing to search go on


@dataclass(frozen=True)
class Deployment:
    criticality: int
    windows: tuple
    packages: dict


@dataclass(frozen=True)
class Advisory:
    package: tuple
    ranges: tuple
    severity: int
    likelihood: int
    exploited_day: int | None


@dataclass(frozen=True)
class Upgrade:
    deployment_id: str
    package: tuple          # (ecosystem, name)
    version: tuple          # the version key, one of releases[package]


def _inside(version, ranges) -> bool:
    for introduced, fixed in ranges:
        if (introduced is None or version >= introduced) and (fixed is None or version < fixed):
            return True
    return False


def _weight(dep, adv, day, due) -> int:
    weight = dep.criticality * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= day:
        weight *= 10
    if day > due:
        weight *= 5
    return weight


def plan(day, slots, deployments, releases, advisories, fix_by, requires) -> list:
    """Rank the open exposures of the deployments open on `day` by weight and walk the list.
    For each deployment and package without an upgrade yet, take the oldest newer release
    outside every range of the ranked advisory that rule 3 lets join the plan and that keeps
    the plan within `slots` slots (an upgrade of a plain package takes a slot of its own;
    upgrades of one other package to one version share a slot). An exposure no such release
    closes is passed over. Walk again after a walk that added an upgrade. After a walk that
    added nothing, take the first exposure on the list that a set of upgrades of its
    deployment, which rule 3 allows to join the plan together, would close, add such a set
    with the fewest upgrades and walk again; stop when there is none."""
    started = time.monotonic()
    cutoff = getattr(releases, "deadline", None)      # a deps.Shared brings the request's own
    ranked = []
    for (dep_id, adv_id), due in fix_by.items():
        dep = deployments.get(dep_id)
        adv = advisories.get(adv_id)
        if dep is None or adv is None or day % 7 not in dep.windows or adv.package not in dep.packages:
            continue
        ranked.append((-_weight(dep, adv, day, due), dep_id, adv_id))
    ranked.sort()
    chosen: dict[str, dict] = {}          # deployment -> {package: version key}
    groups: set = set()                   # non-plain (package, version key) already paid
    used = 0
    order: list = []                      # the upgrades in the order they were added
    contexts: dict[str, Context] = {}
    revision: dict[str, int] = {}         # how many times a deployment's upgrades changed
    refused: dict[tuple, tuple] = {}      # an exposure passed over, and what the plan was then

    def context(dep_id) -> Context:
        found = contexts.get(dep_id)
        if found is None:
            found = contexts[dep_id] = Context(deployments[dep_id].packages, requires)
        return found

    def cost(pk, key) -> int:
        return 1 if pk[0] == "plain" or (pk, key) not in groups else 0

    def add(dep_id, changes) -> None:
        nonlocal used
        for pk, key in changes.items():
            used += cost(pk, key)
            if pk[0] != "plain":
                groups.add((pk, key))
            chosen.setdefault(dep_id, {})[pk] = key
            order.append(Upgrade(dep_id, pk, key))
        revision[dep_id] = revision.get(dep_id, 0) + 1

    closing: dict[tuple, list] = {}       # (advisory, running version) -> the releases that close it
    allowed: dict[str, tuple] = {}        # deployment -> (its revision, {(package, key): rule 3 allows})

    def closers(dep_id, adv_id, pk):
        running = deployments[dep_id].packages[pk]
        found = closing.get((adv_id, running))
        if found is None:
            keys = releases.get(pk, ())
            ranges = advisories[adv_id].ranges
            found = closing[(adv_id, running)] = [
                k for k in keys[bisect.bisect_right(keys, running):] if not _inside(k, ranges)]
        return found

    def late() -> bool:
        return cutoff is not None and time.monotonic() > cutoff

    out_of_time = False
    while not out_of_time:
        added = False
        for count, (_, dep_id, adv_id) in enumerate(ranked):
            if count & 31 == 31 and late():     # what the plan holds is valid: stop here
                out_of_time = True
                break
            pk = advisories[adv_id].package
            mine = chosen.get(dep_id)
            if mine is not None and pk in mine:
                continue
            state = (revision.get(dep_id, 0), len(groups))
            if refused.get((dep_id, adv_id)) == state:   # nothing it depends on has changed
                continue
            check = context(dep_id)
            for key in closers(dep_id, adv_id, pk):
                if used + cost(pk, key) > slots:
                    continue
                known = allowed.get(dep_id)
                if known is None or known[0] != state[0]:
                    known = allowed[dep_id] = (state[0], {})
                ok = known[1].get((pk, key))
                if ok is None:
                    ok = known[1][(pk, key)] = check.valid({**(mine or {}), pk: key})
                if ok:
                    add(dep_id, {pk: key})
                    added = True
                    break
            else:
                refused[(dep_id, adv_id)] = state
        if out_of_time:
            break
        if added:
            continue
        found = None
        failed: set = set()
        for _, dep_id, adv_id in ranked:
            if time.monotonic() - started > WORK_SECONDS or \
                    (cutoff is not None and time.monotonic() > cutoff):
                break
            pk = advisories[adv_id].package
            mine = chosen.get(dep_id) or {}
            if pk in mine:
                continue
            targets = tuple(closers(dep_id, adv_id, pk))
            if not targets or (dep_id, pk, targets) in failed:
                continue
            try:
                found = bundle(deployments[dep_id].packages, mine, pk, targets, releases,
                               requires, groups, slots - used)
            except SearchLimit:             # no answer: the walk goes on, the plan may be underfilled
                found = None
            if found is not None:
                add(dep_id, found)
                break
            failed.add((dep_id, pk, targets))
        if found is None:
            break
    return order
