"""The starting policy (§14 of stage 1, as adapted in stage 2) behind the planner interface.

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
Output: [Upgrade(deployment_id, (ecosystem, package), version key)]; the service maps the key
back to the release as it was released.
"""
from __future__ import annotations

from dataclasses import dataclass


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


def open_for_upgrades(deployment, day) -> bool:
    """Spec rule 3: the day is in the windows (the service already left out frozen ones)."""
    return day % 7 in deployment.windows


def plan(day, slots, deployments, releases, advisories, fix_by) -> list:
    """Rank open exposures on upgradable deployments by weight and walk the list. For each
    deployment and package without an upgrade yet, take the oldest newer release outside
    every range of the ranked advisory that keeps the plan within `slots` slots (an upgrade
    of a plain package takes a slot of its own; upgrades of one other package to one version
    share a slot). An exposure no such release closes is passed over."""
    ranked = []
    for (dep_id, adv_id), due in fix_by.items():
        dep = deployments.get(dep_id)
        adv = advisories.get(adv_id)
        if dep is None or adv is None or not open_for_upgrades(dep, day):
            continue
        if adv.package not in dep.packages:
            continue
        weight = dep.criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            weight *= 10
        if day > due:
            weight *= 5
        ranked.append((-weight, dep_id, adv_id))
    ranked.sort()
    chosen, seen, groups, used = [], set(), set(), 0
    for _, dep_id, adv_id in ranked:
        adv = advisories[adv_id]
        pk = adv.package
        if (dep_id, pk) in seen:
            continue
        running = deployments[dep_id].packages[pk]
        for candidate in releases.get(pk, ()):
            if candidate <= running or _inside(candidate, adv.ranges):
                continue
            group = (pk, candidate)
            extra = 1 if (pk[0] == "plain" or group not in groups) else 0
            if used + extra > slots:
                continue
            seen.add((dep_id, pk))
            if pk[0] != "plain":
                groups.add(group)
            used += extra
            chosen.append(Upgrade(dep_id, pk, candidate))
            break
    return chosen
