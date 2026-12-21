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

from deps import SearchLimit, bundle, valid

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

    def closers(dep_id, adv, pk):
        running = deployments[dep_id].packages[pk]
        keys = releases.get(pk, ())
        return [k for k in keys[bisect.bisect_right(keys, running):] if not _inside(k, adv.ranges)]

    while True:
        added = False
        for _, dep_id, adv_id in ranked:
            pk = advisories[adv_id].package
            mine = chosen.get(dep_id)
            if mine is not None and pk in mine:
                continue
            running = deployments[dep_id].packages
            for key in closers(dep_id, advisories[adv_id], pk):
                if used + cost(pk, key) <= slots and valid(running, {**(mine or {}), pk: key}, requires):
                    add(dep_id, {pk: key})
                    added = True
                    break
        if added:
            continue
        found = None
        failed: set = set()
        for _, dep_id, adv_id in ranked:
            if time.monotonic() - started > WORK_SECONDS:
                break
            pk = advisories[adv_id].package
            mine = chosen.get(dep_id) or {}
            if pk in mine:
                continue
            targets = tuple(closers(dep_id, advisories[adv_id], pk))
            if not targets or (dep_id, pk, targets) in failed:
                continue
            try:
                found = bundle(deployments[dep_id].packages, mine, pk, targets, releases,
                               requires, groups, slots - used)
            except SearchLimit:
                found = None
            if found is not None:
                add(dep_id, found)
                break
            failed.add((dep_id, pk, targets))
        if found is None:
            break
    return order
