"""Patch planner (DESIGN.md, "Contract"). Pure and deterministic: no I/O, no clock.

Every (deployment, package) pair with an open exposure, on a deployment that can be patched
today, gets one candidate: the newer release with the best value. The `slots` most valuable
candidates make the plan.

Value of moving a pair to a target release:

* weight of an exposure = the spec §11 weight summed over the next HORIZON days, later days
  discounted: it counts the coming x5 after fix_by and, via `likelihood`, the chance of x10;
* gain = weight of the exposures the target closes, minus the weight of those it would open
  (a release can lie inside another advisory's range);
* a positive gain is scaled by the share of the pair's weight it settles, because whatever
  stays open will need a second slot later;
* and raised for a deployment whose next window is far off, since waiting costs more there.

A candidate only has to close something to be planned, so the plan fills every slot that
can close an exposure (spec §1, rule 4) even where the gain is zero or negative.
"""
from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from heapq import heappush, heappushpop
from itertools import accumulate
from operator import sub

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


# Forecast parameters. They only rank candidates; they never decide what is allowed.
HORIZON = 10                # days of future weight that count
DISCOUNT = 0.8              # per day ahead
EXPLOIT_DELAY = 10.0        # days; mean wait assumed before a likely exploitation shows
WAIT_POWER = 0.2            # how much a far-off next window raises a candidate

# Bound on one plan's work, so it answers in time on any input within spec §2: the number of
# (held advisory, range) pairs weighed exactly. A simulated quarter uses a small fraction.
# Past it, a pair takes the newest release that closes something (rule 4 holds either way).
WORK_LIMIT = 1_000_000

_EXPLOITED = 10             # spec §11
_OVERDUE = 5                # spec §11


def _fix_days(severity: int) -> int:
    """Days from opening to fix-by (spec §9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    return 90 if severity >= 40 else 180


class _Forecast:
    """Integer tables for an exposure's discounted future weight."""

    def __init__(self) -> None:
        days = [round(1000 * DISCOUNT ** k) for k in range(HORIZON)]
        risen = [round(1000 * DISCOUNT ** k * (1.0 - math.exp(-k / EXPLOIT_DELAY)))
                 for k in range(HORIZON)]
        self.days = list(accumulate(days, initial=0))
        self.risen = list(accumulate(risen, initial=0))

    def weight(self, advisory: Advisory, late_from: int) -> int:
        """Forecast weight per unit of criticality of an exposure that is overdue from day
        offset `late_from` (0..HORIZON) on."""
        extra = _OVERDUE - 1
        days = self.days[-1] + extra * (self.days[-1] - self.days[late_from])
        if advisory.exploited_day is not None:
            return advisory.severity * _EXPLOITED * days * 1000
        risen = self.risen[-1] + extra * (self.risen[-1] - self.risen[late_from])
        return advisory.severity * (days * 1000
                                    + (_EXPLOITED - 1) * advisory.likelihood * risen)


class _Package:
    """One package's releases, reduced to the targets that differ in what they expose."""

    def __init__(self, releases: tuple[V, ...], members: list[tuple[str, Advisory]],
                 forecast: _Forecast) -> None:
        bounds = sorted({edge for _, advisory in members
                         for pair in advisory.ranges for edge in pair if edge is not None})
        # Releases between two neighbouring range edges are exposed to the same advisories,
        # so only the newest of each such group is a target.
        newest: dict[int, V] = {}
        for version in releases:
            newest[bisect_right(bounds, version)] = version
        self.targets: list[V] = [newest[group] for group in sorted(newest)]
        self.table: dict[str, list[int]] = {}               # advisory -> weight by late_from
        self.shared: dict[tuple, tuple[list[int], list[int]]] = {}  # see _outlook
        self.spans: dict[str, list[tuple[int, int]]] = {}   # advisory -> targets it covers
        self.fresh: dict[str, int] = {}                     # weight if opened today
        opened = [0] * (len(self.targets) + 1)
        for advisory_id, advisory in members:
            spans = self.spans[advisory_id] = self._covered(advisory)
            table = self.table[advisory_id] = [forecast.weight(advisory, late_from)
                                               for late_from in range(HORIZON + 1)]
            fresh = self.fresh[advisory_id] = table[min(HORIZON, _fix_days(advisory.severity) + 1)]
            for start, end in spans:
                opened[start] += fresh
                opened[end] -= fresh
        self.exposing = list(accumulate(opened[:-1]))       # fresh weight at each target
        self.depth = sum(map(len, self.spans.values())) // len(members) + 1  # ranges each

    def _covered(self, advisory: Advisory) -> list[tuple[int, int]]:
        """Disjoint half-open index spans of the targets inside any of the ranges."""
        spans = []
        for low, high in advisory.ranges:
            start = 0 if low is None else bisect_left(self.targets, low)
            end = len(self.targets) if high is None else bisect_left(self.targets, high)
            if start < end:
                spans.append((start, end))
        spans.sort()
        merged: list[tuple[int, int]] = []
        for start, end in spans:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return merged

    def _outlook(self, ids: tuple[str, ...]) -> tuple[list[int], list[int]]:
        """For a pair holding `ids`: the targets that close at least one of them, and at each
        target the weight it would newly open. Pairs on the same release share this."""
        found = self.shared.get(ids)
        if found is None:
            again = [0] * (len(self.targets) + 1)
            count = [0] * (len(self.targets) + 1)
            for advisory_id in ids:
                fresh = self.fresh[advisory_id]
                for start, end in self.spans[advisory_id]:
                    again[start] += fresh
                    again[end] -= fresh
                    count[start] += 1
                    count[end] -= 1
            closing = [index for index, covering in enumerate(accumulate(count[:-1]))
                       if covering < len(ids)]
            opening = list(map(sub, self.exposing, accumulate(again)))
            found = self.shared[ids] = (closing, opening)
        return found

    def newest_closing(self, running: V, ids: tuple[str, ...]) -> tuple[float, V] | None:
        """The newest release after `running` that closes one of `ids`, valued at nothing."""
        closing, _ = self._outlook(ids)
        if not closing or self.targets[closing[-1]] <= running:
            return None
        return 0.0, self.targets[closing[-1]]

    def best(self, running: V, held: list[tuple[str, int]]) -> tuple[float, V] | None:
        """(value per unit of criticality, target) of the best release newer than `running`
        that closes one of `held` = [(advisory_id, late_from)], or None if none closes any."""
        first = bisect_right(self.targets, running)
        size = len(self.targets)
        if first == size:
            return None
        closing, opening = self._outlook(tuple(advisory_id for advisory_id, _ in held))
        newer = bisect_left(closing, first)
        if newer == len(closing):
            return None
        stuck_diff = [0] * (size + 1)       # held weight still open at each target
        total = 0
        for advisory_id, late_from in held:
            weight = self.table[advisory_id][late_from]
            total += weight
            for start, end in self.spans[advisory_id]:
                stuck_diff[start] += weight
                stuck_diff[end] -= weight
        stuck = list(accumulate(stuck_diff))
        best_value, best_index = -math.inf, -1
        for index in closing[newer:]:
            kept = stuck[index]
            gain = total - kept - opening[index]
            value = gain * gain / (gain + kept) if gain > 0 else gain
            if value >= best_value:         # ties go to the newer release
                best_value, best_index = value, index
        return float(best_value), self.targets[best_index]


def _wait(day: int, windows: tuple[int, ...]) -> int:
    """Days until the next window after `day`."""
    return min((window - day - 1) % 7 for window in windows) + 1


def plan(day: int, slots: int, deployments: dict[str, Deployment],
         releases: dict[str, tuple[V, ...]], advisories: dict[str, Advisory],
         fix_by: dict[tuple[str, str], int]) -> list[Upgrade]:
    """The upgrades for `day`, most valuable first.

    `releases[package]` is ascending; `fix_by` has one entry per open exposure, keyed
    (deployment_id, advisory_id).
    """
    if slots <= 0:
        return []
    weekday = day % 7
    patchable = {deployment_id for deployment_id, deployment in deployments.items()
                 if weekday in deployment.windows}
    package_of = {advisory_id: advisory.package for advisory_id, advisory in advisories.items()}

    held: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for (deployment_id, advisory_id), due in fix_by.items():
        if deployment_id in patchable:
            late_from = due - day + 1
            late_from = 0 if late_from < 0 else HORIZON if late_from > HORIZON else late_from
            key = (deployment_id, package_of[advisory_id])
            pair = held.get(key)
            if pair is None:
                pair = held[key] = []
            pair.append((advisory_id, late_from))
    if not held:
        return []

    wanted = {package for _, package in held}
    members: dict[str, list[tuple[str, Advisory]]] = {package: [] for package in wanted}
    for advisory_id in sorted(advisories):
        advisory = advisories[advisory_id]
        if advisory.package in wanted:
            members[advisory.package].append((advisory_id, advisory))
    forecast = _Forecast()
    packages = {package: _Package(releases.get(package, ()), members[package], forecast)
                for package in sorted(wanted)}

    # A pair's value never exceeds the weight it holds, so pairs are looked at in the order
    # of that ceiling and the search stops once no later pair can enter the plan.
    ranked = []
    for (deployment_id, package), exposures in held.items():
        deployment = deployments[deployment_id]
        table = packages[package].table
        total = sum(table[advisory_id][late_from] for advisory_id, late_from in exposures)
        factor = _wait(day, deployment.windows) ** WAIT_POWER
        ceiling = total * deployment.criticality * factor
        ranked.append((-ceiling, deployment_id, package, factor, exposures))
    ranked.sort()

    cache: dict[tuple, tuple[float, V] | None] = {}
    candidates = []
    work = 0
    leaders: list[float] = []           # min-heap of the `slots` best values so far
    for negated_ceiling, deployment_id, package, factor, exposures in ranked:
        if len(leaders) == slots and -negated_ceiling < leaders[0]:
            break
        deployment = deployments[deployment_id]
        running = deployment.packages[package]
        exposures.sort()
        key = (package, running, tuple(exposures))
        if key not in cache:
            group = packages[package]
            work += len(exposures) * group.depth
            cache[key] = (group.best(running, exposures) if work <= WORK_LIMIT else
                          group.newest_closing(running, tuple(a for a, _ in exposures)))
        found = cache[key]
        if found is None:
            continue
        value, version = found
        value *= deployment.criticality
        if value > 0:
            value *= factor
        candidates.append((-value, deployment_id, package, version))
        if len(leaders) < slots:
            heappush(leaders, value)
        else:
            heappushpop(leaders, value)

    candidates.sort()
    return [Upgrade(deployment_id, package, version)
            for _, deployment_id, package, version in candidates[:slots]]
