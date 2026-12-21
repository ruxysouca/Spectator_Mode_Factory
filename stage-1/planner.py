"""Patch planner (DESIGN.md, "Contract"). Pure and deterministic: no I/O, no clock.

Interface skeleton: `plan` currently returns a simple rule-abiding plan (spec §1, rules 3
and 4) so the service can be wired against it. The optimizer replaces its body only.
"""
from __future__ import annotations

from dataclasses import dataclass

V = tuple[int, int, int]


@dataclass(frozen=True)
class Deployment:
    criticality: int
    windows: tuple[int, ...]
    packages: dict[str, V]          # package -> running version


@dataclass(frozen=True)
class Advisory:
    package: str
    ranges: tuple[tuple[V | None, V | None], ...]   # (introduced, fixed); fixed excluded
    severity: int
    likelihood: int                 # per mille
    exploited_day: int | None


@dataclass(frozen=True)
class Upgrade:
    deployment_id: str
    package: str
    version: V


def _inside(version: V, ranges: tuple[tuple[V | None, V | None], ...]) -> bool:
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def plan(day: int, slots: int, deployments: dict[str, Deployment],
         releases: dict[str, tuple[V, ...]], advisories: dict[str, Advisory],
         fix_by: dict[tuple[str, str], int]) -> list[Upgrade]:
    """The upgrades for `day`, most valuable first.

    `releases[package]` is ascending; `fix_by` has one entry per open exposure, keyed
    (deployment_id, advisory_id).
    """
    chosen: dict[tuple[str, str], Upgrade] = {}
    for deployment_id, advisory_id in sorted(fix_by):
        if len(chosen) >= slots:
            break
        deployment = deployments[deployment_id]
        if day % 7 not in deployment.windows:
            continue
        advisory = advisories[advisory_id]
        package = advisory.package
        if (deployment_id, package) in chosen:
            continue
        running = deployment.packages[package]
        for version in reversed(releases.get(package, ())):
            if version <= running:
                break
            if not _inside(version, advisory.ranges):
                chosen[deployment_id, package] = Upgrade(deployment_id, package, version)
                break
    return list(chosen.values())
