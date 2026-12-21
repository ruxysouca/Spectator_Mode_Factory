"""Patch planner (DESIGN.md, "Planner contract"). Pure and deterministic: no I/O, no clock.

A package is keyed (ecosystem, name) and a version is any key that orders the versions of its
package, equal exactly for the same version. Frozen deployments are passed over; the caller
leaves yanked releases out.

Slots (spec stage 2, "Plans"): each `plain` upgrade takes one; the upgrades of any other
package to one version take one together, on however many deployments. So the plan is chosen
greedily among slot-sized items: a single `plain` upgrade, or one (package, release) pair with
every deployment that gains from it.

Value of moving a deployment's package to a target release:

* weight of an exposure = the spec §11 weight summed over the next HORIZON days, later days
  discounted: it counts the coming x5 after fix_by and, via `likelihood`, the chance of x10;
* gain = weight of the exposures the target closes, minus the weight of those it would open
  (a release can lie inside another advisory's range);
* a positive gain is scaled by the share of the pair's weight it settles, because whatever
  stays open will need a second slot later;
* and raised for a deployment whose next window is far off, since waiting costs more there.

An item worth nothing or less is taken only to fill a slot that could still close an exposure
(spec §1, rule 4). Deployments with nothing open ride along on a paid release that no advisory
covers, at no cost.
"""
from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from heapq import heapify, heappop, heappush, heappushpop
from itertools import accumulate
from operator import sub

INTERFACE = 2                 # shared with baseline.py; the service checks it

P = tuple[str, str]           # (ecosystem, name)
V = tuple                     # orders the versions of one package

PLAIN = "plain"               # the ecosystem whose upgrades each take a slot of their own


@dataclass(frozen=True)
class Deployment:
    criticality: int
    windows: tuple[int, ...]
    packages: dict[P, V]            # package -> running version
    freezes: tuple[tuple[int, int], ...] = ()       # (from, until) days, both included


@dataclass(frozen=True)
class Advisory:
    pkg: P
    ranges: tuple[tuple[V | None, V | None], ...]   # (introduced, fixed); fixed excluded
    severity: int
    likelihood: int                 # per mille
    exploited_day: int | None


@dataclass(frozen=True)
class Upgrade:
    deployment_id: str
    ecosystem: str
    package: str
    version: V


# Forecast parameters. They only rank candidates; they never decide what is allowed.
HORIZON = 10                # days of future weight that count
DISCOUNT = 0.8              # per day ahead
EXPLOIT_DELAY = 10.0        # days; mean wait assumed before a likely exploitation shows
WAIT_POWER = 0.2            # how much a far-off next window raises a candidate

# Bound on one plan's work, so it answers in time on any input within spec §2. A unit is one
# (held advisory, range) pair weighed, or one release scored for a pair; the largest simulated
# quarter uses under a thousand in a plan. Past the bound, a pair takes the newest release
# that closes something (rule 4 holds either way). The heaviest pairs are weighed first.
WORK_LIMIT = 300_000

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
        covering = [0] * (len(self.targets) + 1)
        for spans in self.spans.values():
            for start, end in spans:
                covering[start] += 1
                covering[end] -= 1
        self.clean = [not count for count in accumulate(covering[:-1])]  # in no range at all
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

    def newest_closing(self, running: V, ids: tuple[str, ...]) -> list[tuple[int, float]]:
        """The newest release after `running` that closes one of `ids`, valued at nothing."""
        closing, _ = self._outlook(ids)
        if not closing or self.targets[closing[-1]] <= running:
            return []
        return [(closing[-1], 0.0)]

    def scores(self, running: V, held: list[tuple[str, int]]) -> list[tuple[int, float]]:
        """(target, value per unit of criticality) for every target newer than `running` that
        closes one of `held` = [(advisory_id, late_from)]."""
        first = bisect_right(self.targets, running)
        size = len(self.targets)
        if first == size:
            return []
        closing, opening = self._outlook(tuple(advisory_id for advisory_id, _ in held))
        newer = bisect_left(closing, first)
        if newer == len(closing):
            return []
        stuck_diff = [0] * (size + 1)       # held weight still open at each target
        total = 0
        for advisory_id, late_from in held:
            weight = self.table[advisory_id][late_from]
            total += weight
            for start, end in self.spans[advisory_id]:
                stuck_diff[start] += weight
                stuck_diff[end] -= weight
        stuck = list(accumulate(stuck_diff))
        found = []
        for index in closing[newer:]:
            kept = stuck[index]
            gain = total - kept - opening[index]
            found.append((index, gain * gain / (gain + kept) if gain > 0 else float(gain)))
        return found


def _best(scores: list[tuple[int, float]]) -> tuple[float, int]:
    """(value, target) of the best score; ties go to the newer release."""
    return max((value, index) for index, value in scores)


class _Alike:
    """Pairs that run the same release of a shared package with the same exposures, as far
    off their fix-by days: every target is worth the same to each, per unit of criticality."""

    def __init__(self, package: P, scores: list[tuple[int, float]]) -> None:
        self.package = package
        self.scores = scores
        self.members: list[str] = []    # deployment ids
        self.mass = 0.0                 # their criticality, raised for rare windows
        self.target = -1                # the chosen target, or -1
        self.gain = 0.0                 # its value, when positive


def _wait(day: int, windows: tuple[int, ...]) -> int:
    """Days until the next window after `day`."""
    return min((window - day - 1) % 7 for window in windows) + 1


class _Draft:
    """The plan being built: which slots are paid for and who moves where."""

    def __init__(self, slots: int) -> None:
        self.slots = slots
        self.used = 0
        self.single: dict[tuple[str, P], V] = {}            # plain upgrades
        self.paid: dict[tuple[P, int], int] = {}            # shared (package, target) -> riders

    def add_single(self, deployment_id: str, package: P, version: V) -> None:
        self.single[deployment_id, package] = version
        self.used += 1

    def move(self, alike: _Alike, target: int, value: float) -> None:
        """Send `alike` to `target`, paying its slot if nobody has, and freeing the slot of a
        release that is left with no rider."""
        key = (alike.package, target)
        if key not in self.paid:
            self.paid[key] = 0
            self.used += 1
        self.paid[key] += 1
        if alike.target >= 0:
            old = (alike.package, alike.target)
            self.paid[old] -= 1
            if not self.paid[old]:
                del self.paid[old]
                self.used -= 1
        alike.target, alike.gain = target, max(value, 0.0)


def _fill(draft: _Draft, singles: list[tuple], groups: list[_Alike]) -> None:
    """Choose what takes the slots. `singles` are (-value, deployment, package, version) for
    plain upgrades, `groups` the shared pairs."""
    riders: dict[tuple[P, int], list[tuple[_Alike, float]]] = {}
    for alike in groups:
        for target, value in alike.scores:
            if value > 0:
                riders.setdefault((alike.package, target), []).append((alike, value))

    # 1. Greedy by what each slot adds. A shared release is worth what it adds over the
    #    targets its riders already have; that only falls, so stale entries are re-queued.
    #    Paying a release moves everyone it helps, so nobody is left who would gain from a
    #    paid one; a release all of its riders have left gives its slot back.
    queue = [(negated, deployment_id, package, 0, version)
             for negated, deployment_id, package, version in singles if negated < 0]
    for (package, target), found in riders.items():
        worth = sum(alike.mass * value for alike, value in found)
        queue.append((-worth, found[0][0].members[0], package, -target, None))
    heapify(queue)
    while queue and draft.used < draft.slots:
        negated, deployment_id, package, order, version = heappop(queue)
        if package[0] == PLAIN:
            draft.add_single(deployment_id, package, version)
            continue
        found = riders[package, -order]
        worth = sum(alike.mass * (value - alike.gain)
                    for alike, value in found if value > alike.gain)
        if worth <= 0:
            continue
        if queue and worth < -queue[0][0]:
            heappush(queue, (-worth, deployment_id, package, order, None))
            continue
        for alike, value in found:
            if value > alike.gain:
                draft.move(alike, -order, value)

    # 2. Rule 4: while a slot is free, everything that can still close something is taken,
    #    however little it is worth.
    rest = [(negated, deployment_id, package, 0, version)
            for negated, deployment_id, package, version in singles
            if (deployment_id, package) not in draft.single]
    for number, alike in enumerate(groups):
        if alike.target < 0:
            worth = alike.mass * _best(alike.scores)[0]
            rest.append((-worth, alike.members[0], alike.package, number, None))
    rest.sort()
    for _, deployment_id, package, number, version in rest:
        if draft.used >= draft.slots:
            break
        if package[0] == PLAIN:
            draft.add_single(deployment_id, package, version)
            continue
        alike = groups[number]
        paid = [(value, target) for target, value in alike.scores
                if (package, target) in draft.paid]
        value, target = max(paid) if paid else _best(alike.scores)    # a paid one is free
        draft.move(alike, target, value)


def plan(day: int, slots: int, deployments: dict[str, Deployment],
         releases: dict[P, tuple[V, ...]], advisories: dict[str, Advisory],
         fix_by: dict[tuple[str, str], int], release_text: dict | None = None) -> list[Upgrade]:
    """The upgrades for `day`.

    `releases[package]` holds the releases that may be planned, ascending; `fix_by` has one
    entry per open exposure, keyed (deployment_id, advisory_id). No input is changed.
    `release_text` is part of the shared interface and not needed here.
    """
    if slots <= 0:
        return []
    weekday = day % 7
    patchable = {deployment_id for deployment_id, deployment in deployments.items()
                 if weekday in deployment.windows
                 and not any(start <= day <= until for start, until in deployment.freezes)}
    package_of = {advisory_id: advisory.pkg for advisory_id, advisory in advisories.items()}

    held: dict[tuple[str, P], list[tuple[str, int]]] = {}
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
    members: dict[P, list[tuple[str, Advisory]]] = {package: [] for package in wanted}
    for advisory_id in sorted(advisories):
        advisory = advisories[advisory_id]
        if advisory.pkg in wanted:
            members[advisory.pkg].append((advisory_id, advisory))
    forecast = _Forecast()
    packages = {package: _Package(releases.get(package, ()), members[package], forecast)
                for package in sorted(wanted)}
    factors = {deployment_id: _wait(day, deployments[deployment_id].windows) ** WAIT_POWER
               for deployment_id in patchable}

    cache: dict[tuple, object] = {}
    work = 0

    def weigh(package: P, running: V, exposures: list[tuple[str, int]]) -> tuple:
        """The cache key of a pair and, when new, its scores within the work bound."""
        nonlocal work
        exposures.sort()
        key = (package, running, tuple(exposures))
        if key in cache:
            return key, None
        group = packages[package]
        work += len(exposures) * group.depth
        if work <= WORK_LIMIT:
            found = group.scores(running, exposures)
            work += len(found)
            return key, found
        return key, group.newest_closing(running, tuple(a for a, _ in exposures))

    # Pairs by the most they can be worth (the weight they hold), heaviest first.
    ranked = []
    for pair in sorted(held):
        deployment_id, package = pair
        table = packages[package].table
        total = sum(table[advisory_id][late_from] for advisory_id, late_from in held[pair])
        ceiling = total * deployments[deployment_id].criticality * factors[deployment_id]
        ranked.append((-ceiling, deployment_id, package))
    ranked.sort()

    # A plain pair is one slot, so it needs weighing only while it can be among the `slots`
    # best. A shared release adds up its riders, so every shared pair is weighed.
    singles = []
    groups: list[_Alike] = []
    leaders: list[float] = []           # min-heap of the `slots` best plain values so far
    for negated_ceiling, deployment_id, package in ranked:
        plain = package[0] == PLAIN
        if plain and len(leaders) == slots and -negated_ceiling < leaders[0]:
            continue
        deployment = deployments[deployment_id]
        key, scores = weigh(package, deployment.packages[package], held[deployment_id, package])
        if plain:
            if scores is not None:
                cache[key] = _best(scores) if scores else None
            found = cache[key]
            if found is None:
                continue
            value, target = found
            value *= deployment.criticality
            if value > 0:
                value *= factors[deployment_id]
            singles.append((-value, deployment_id, package, packages[package].targets[target]))
            if len(leaders) < slots:
                heappush(leaders, value)
            else:
                heappushpop(leaders, value)
        else:
            if scores is not None:
                alike = cache[key] = _Alike(package, scores)
                if scores:
                    groups.append(alike)
            alike = cache[key]
            if alike.scores:
                alike.members.append(deployment_id)
                alike.mass += deployment.criticality * factors[deployment_id]

    draft = _Draft(slots)
    _fill(draft, singles, groups)

    upgrades = [Upgrade(deployment_id, *package, version)
                for (deployment_id, package), version in draft.single.items()]
    upgrades += [Upgrade(deployment_id, *alike.package,
                         packages[alike.package].targets[alike.target])
                 for alike in groups if alike.target >= 0 for deployment_id in alike.members]
    upgrades += _ride_along(deployments, patchable, held, packages, draft)
    return upgrades


def _ride_along(deployments: dict[str, Deployment], patchable: set[str], held: dict,
                packages: dict[P, _Package], draft: _Draft) -> list[Upgrade]:
    """Deployments with nothing open move to a paid release that no advisory covers."""
    clean: dict[P, list[V]] = {}
    for package, target in sorted(draft.paid):
        if packages[package].clean[target]:
            clean.setdefault(package, []).append(packages[package].targets[target])
    found = []
    for deployment_id in sorted(patchable):
        for package, running in sorted(deployments[deployment_id].packages.items()):
            versions = clean.get(package)
            if versions and versions[-1] > running and (deployment_id, package) not in held:
                found.append(Upgrade(deployment_id, *package, versions[-1]))
    return found
