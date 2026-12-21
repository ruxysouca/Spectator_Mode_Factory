"""The §14 starting policy behind the planner interface.

Used by the service when `planner.py` is missing, raises, or returns a plan that breaks rules
3 and 4 of §1. It declares the same types and `plan` signature as `planner.py`.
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
    package: str
    ranges: tuple
    severity: int
    likelihood: int
    exploited_day: int | None


@dataclass(frozen=True)
class Upgrade:
    deployment_id: str
    package: str
    version: tuple


def _inside(version, ranges) -> bool:
    for introduced, fixed in ranges:
        if (introduced is None or version >= introduced) and (fixed is None or version < fixed):
            return True
    return False


def plan(day, slots, deployments, releases, advisories, fix_by) -> list:
    """Rank open exposures on windowed deployments by weight; take, per deployment and
    package, the oldest newer release outside every range of the ranked advisory."""
    ranked = []
    for (dep_id, adv_id), due in fix_by.items():
        dep = deployments.get(dep_id)
        adv = advisories.get(adv_id)
        if dep is None or adv is None or day % 7 not in dep.windows:
            continue
        running = dep.packages.get(adv.package)
        if running is None:
            continue
        target = None
        for candidate in releases.get(adv.package, ()):
            if candidate > running and not _inside(candidate, adv.ranges):
                target = candidate
                break
        if target is None:
            continue
        weight = dep.criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            weight *= 10
        if day > due:
            weight *= 5
        ranked.append((-weight, dep_id, adv_id, adv.package, target))
    ranked.sort()
    chosen, seen = [], set()
    for _, dep_id, _, package, target in ranked:
        if len(chosen) >= slots:
            break
        if (dep_id, package) in seen:
            continue
        seen.add((dep_id, package))
        chosen.append(Upgrade(dep_id, package, target))
    return chosen
