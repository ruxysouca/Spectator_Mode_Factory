"""Patch planner (DESIGN.md, "Ownership and interface"). Pure: no I/O, no input changed. The same input gives the
same plan; only a request that is running out of time searches less (see RANK_GRACE).

A package is keyed (ecosystem, name) and a version is any key that orders the versions of its
package, equal exactly for the same version. The caller leaves out deployments that are frozen
today and releases that are yanked. `requires[package, version]` lists what a release requires,
as (required package, introduced | None, fixed | None).

The caller's `fix_by` leaves out the exposures a team has accepted for the plan's day (spec
stage 4, "Accepted risk"): an advisory that covers a running version without a pair there is such
a risk, so it is nothing a plan has to close, nor something a move that keeps it newly opens.

Rules (spec stage 3, "Plans"). The upgrades of one deployment are carried out together, and
after them every requirement of an upgraded package and on an upgraded package holds (rule 3).
Each `plain` upgrade takes a slot; the upgrades of any other package to one version take one
together, on however many deployments. A plan takes fewer slots than it has only when no set of
upgrades of one deployment, which rule 3 allows to be added together, would close an open
exposure (rule 4).

How it works:

* Packages of a deployment that no requirement ties to another are chosen one by one.
* The tied ones are a small constraint problem (`_Config`): one variable per package, its value
  "stay" or a target release, one constraint per requirement. A set of upgrades that closes
  something is a solution of it.
* The choice is greedy over what paying for new slot keys unlocks (`_Search`): a single `plain`
  upgrade, a shared release with every deployment that gains from it, or a set of upgrades that
  go together.
* While a slot is free everything that can still close an exposure is added, then deployments
  with nothing open ride along on paid releases that no advisory covers, at no cost.
* Last, while a slot is still free, the service's own rule-4 question (`deps.bundle`) is asked
  for every open pair of a tied deployment: a set this search gave up on is added, and the
  answers stay in the request's memo for the service's check.

Value of moving a deployment's package to a target release:

* weight of an exposure = the spec §11 weight summed over the next HORIZON days, later days
  discounted: it counts the coming x5 after fix_by and, via `likelihood`, the chance of x10;
* gain = weight of the exposures the target closes, minus the weight of those it would open
  (a release can lie inside another advisory's range);
* a positive gain is scaled by the share of the pair's weight it settles, because whatever
  stays open will need a second slot later;
* and raised for a deployment whose next window is far off, since waiting costs more there;
* lowered for a deployment in `releases.unreported`: its team has not carried out the upgrades
  last planned for it, so a slot spent there is likely wasted (see UNREPORTED_WEIGHT).

Upgrades worth nothing or less are taken only to fill a slot (rule 4).
"""
from __future__ import annotations

import math
import time
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from heapq import heapify, heappop, heappush, heappushpop
from itertools import accumulate
from operator import or_, sub

try:
    import deps                     # the service's bundle search and its per-request memo
except ImportError:                 # the planner also runs without the service
    deps = None

P = tuple[str, str]           # (ecosystem, name)
V = tuple                     # orders the versions of one package
Needs = tuple                 # ((required package, introduced | None, fixed | None), ...)

PLAIN = "plain"               # the ecosystem whose upgrades each take a slot of their own


@dataclass(frozen=True)
class Deployment:
    criticality: int
    windows: tuple[int, ...]
    packages: dict[P, V]            # package -> running version


@dataclass(frozen=True)
class Advisory:
    package: P
    ranges: tuple[tuple[V | None, V | None], ...]   # (introduced, fixed); fixed excluded
    severity: int
    likelihood: int                 # per mille
    exploited_day: int | None


@dataclass(frozen=True)
class Upgrade:
    deployment_id: str
    package: P
    version: V


# Forecast parameters. They only rank candidates; they never decide what is allowed.
ALPHA = 0.5                 # sets are ranked by value added / new slots ** ALPHA
HORIZON = 10                # days of future weight that count
DISCOUNT = 0.8              # per day ahead
EXPLOIT_DELAY = 10.0        # days; mean wait assumed before a likely exploitation shows
WAIT_POWER = 0.2            # how much a far-off next window raises a candidate
# `releases.unreported`, when the service sets it: the deployments whose last planned upgrades
# (within a week) are all still not reported. Ranking only; rules 3 and 4 do not look at it.
UNREPORTED_WEIGHT = 0.3

# Bound on one plan's work, so it answers in time on any input within spec §2. A unit is one
# (held advisory, range) pair weighed, or one release scored for a pair; the largest simulated
# quarter uses under a thousand in a plan. Past the bound, a pair takes the newest release
# that closes something (rule 4 holds either way). The heaviest pairs are weighed first.
WORK_LIMIT = 300_000

# Bounds on the search for upgrades that have to go together (spec stage 3, rules 3 and 4).
# A node is one narrowing of the choices. Ranking stops early; filling a free slot, which
# rule 4 requires, searches much further.
RANK_TARGETS = 6            # targets per tied package whose completion is looked for
RANK_NODES = 40             # per target
PLAN_NODES = 15_000         # per plan, while ranking
PLAN_ARCS = 4_000           # requirement pairs set up per plan, while ranking
FILL_NODES = 2_000          # per target, when a slot is free
# The service gives a plan request a deadline (`releases.deadline`, a time.monotonic() value):
# until then it can prove rule 4. A plan that ranks sets a little past it is still accepted, so
# ranking stops RANK_GRACE after it and filling slots FILL_GRACE after it, with what it has.
RANK_GRACE = 0.05
FILL_GRACE = 0.25
NEVER = 1 << 30             # more slots than any plan has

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
                 forecast: _Forecast, edges: set = frozenset(),
                 needs: dict[V, Needs] = {}) -> None:
        bounds = sorted({edge for _, advisory in members
                         for pair in advisory.ranges for edge in pair if edge is not None}
                        | edges)
        # Releases between the same range edges that require the same are interchangeable
        # (same advisories, same requirements on and of them), so only the newest of each
        # such group is a target.
        newest: dict[tuple[int, Needs], V] = {}
        for version in releases:
            newest[bisect_right(bounds, version), needs.get(version, ())] = version
        self.targets: list[V] = sorted(newest.values())
        self.needs: list[Needs] = [needs.get(version, ()) for version in self.targets]
        self.ahead: list[frozenset] = [frozenset()]         # required by targets[i:]
        for wanted in reversed(self.needs):
            names = {required for required, _, _ in wanted}
            self.ahead.append(self.ahead[-1] if names <= self.ahead[-1]
                              else self.ahead[-1] | names)
        self.ahead.reverse()
        self.effects: dict[tuple, tuple] = {}               # see effect()
        self.wants: dict[P, list] | None = None             # see asks()
        self.table: dict[str, list[int]] = {}               # advisory -> weight by late_from
        self.members = members
        self.present: dict[V, tuple] = {}                   # running -> advisories covering it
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
        self.depth = sum(map(len, self.spans.values())) // max(len(members), 1) + 1  # ranges each

    def asks(self, required: P) -> list:
        """(t + 1, low, high) for every range that targets[t] asks of `required`."""
        wants = self.wants
        if wants is None:
            wants = self.wants = {}
            for value, needs in enumerate(self.needs, 1):
                for name, low, high in needs:
                    wants.setdefault(name, []).append((value, low, high))
        return wants.get(required, [])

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

    def accepted(self, running: V, ids: tuple[str, ...] = ()) -> tuple[str, ...]:
        """The advisories covering `running` that are not among `ids`, the ones a pair holds:
        the risk it has accepted."""
        covering = self.present.get(running)
        if covering is None:
            covering = self.present[running] = tuple(
                advisory_id for advisory_id, advisory in self.members
                if any(_within(running, low, high) for low, high in advisory.ranges))
        if covering == ids:                 # the usual case: the pair holds all that covers it
            return ()
        held = set(ids)                     # a pair may hold hundreds
        return tuple(advisory_id for advisory_id in covering if advisory_id not in held)

    def opened(self, target: int, accepted: tuple[str, ...]) -> int:
        """The weight a move to `target` newly opens on a pair that holds nothing."""
        return self.exposing[target] - sum(
            self.fresh[advisory_id] for advisory_id in accepted
            if any(start <= target < end for start, end in self.spans[advisory_id]))

    def _outlook(self, ids: tuple[str, ...], accepted: tuple[str, ...]) -> tuple:
        """For a pair holding `ids`: the targets that close at least one of them, and at each
        target the weight it would newly open, which is none for what it holds or has
        `accepted`. Pairs on the same release share this."""
        key = (ids, accepted)
        found = self.shared.get(key)
        if found is None:
            again = [0] * (len(self.targets) + 1)
            count = [0] * (len(self.targets) + 1)
            for advisory_id in ids + accepted:
                fresh = self.fresh[advisory_id]
                for start, end in self.spans[advisory_id]:
                    again[start] += fresh
                    again[end] -= fresh
            for advisory_id in ids:
                for start, end in self.spans[advisory_id]:
                    count[start] += 1
                    count[end] -= 1
            closing = [index for index, covering in enumerate(accumulate(count[:-1]))
                       if covering < len(ids)]
            opening = list(map(sub, self.exposing, accumulate(again)))
            found = self.shared[key] = (closing, opening)
        return found

    def effect(self, held: tuple[tuple[str, int], ...],
               accepted: tuple[str, ...] = ()) -> tuple:
        """(closing targets, gain at each target, held weight still open at each) for a pair
        holding `held` = ((advisory_id, late_from), ...)."""
        key = (held, accepted)
        found = self.effects.get(key)
        if found is None:
            closing, opening = self._outlook(tuple(advisory_id for advisory_id, _ in held),
                                             accepted)
            stuck_diff = [0] * (len(self.targets) + 1)
            total = 0
            for advisory_id, late_from in held:
                weight = self.table[advisory_id][late_from]
                total += weight
                for start, end in self.spans[advisory_id]:
                    stuck_diff[start] += weight
                    stuck_diff[end] -= weight
            stuck = list(accumulate(stuck_diff[:-1]))
            gain = [total - kept - new for kept, new in zip(stuck, opening)]
            found = self.effects[key] = (closing, gain, stuck)
        return found

    def newest_closing(self, running: V, ids: tuple[str, ...]) -> list[tuple[int, float]]:
        """The newest release after `running` that closes one of `ids`, valued at nothing."""
        closing, _ = self._outlook(ids, self.accepted(running, ids))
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
        ids = tuple(advisory_id for advisory_id, _ in held)
        closing, opening = self._outlook(ids, self.accepted(running, ids))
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
    """The plan being built: the slots paid for and who moves where. A slot's key is
    (deployment_id, package) for a `plain` upgrade and (package, target) otherwise."""

    def __init__(self, slots: int) -> None:
        self.slots = slots
        self.paid: dict[tuple, int] = {}                    # key -> upgrades that use it
        self.shared: dict[P, int] = {}                      # package -> paid values (`_Link`)
        self.single: dict[tuple[str, P], V] = {}            # plain upgrades outside units

    @property
    def free(self) -> int:
        return self.slots - len(self.paid)

    def pay(self, key: tuple) -> bool:
        """Count one more upgrade on `key`; true when that takes a new slot."""
        users = self.paid.get(key, 0)
        self.paid[key] = users + 1
        if not users and isinstance(key[1], int):           # (package, target), not plain
            self.shared[key[0]] = self.shared.get(key[0], 0) | 2 << key[1]
        return not users

    def add_single(self, deployment_id: str, package: P, version: V) -> None:
        self.single[deployment_id, package] = version
        self.pay((deployment_id, package))

    def move(self, alike: _Alike, target: int, value: float) -> bool:
        """Send `alike` to `target`, freeing the slot of a release left with no rider; true
        when the target takes a new slot."""
        new = self.pay((alike.package, target))
        if alike.target >= 0:
            old = (alike.package, alike.target)
            self.paid[old] -= 1
            if not self.paid[old]:
                del self.paid[old]
                self.shared[alike.package] &= ~(2 << alike.target)
        alike.target, alike.gain = target, max(value, 0.0)
        return new


class _Link:
    """What the releases of one package ask of another, shared by every deployment that runs
    both. A value is what a package does in a plan: 0 stays, t + 1 moves to its targets[t];
    a set of values is a bit mask. Targets ascend, so those inside a range are a run of bits."""

    def __init__(self, holder: _Package, required: P, wanted: _Package) -> None:
        self.required = required
        self.targets = wanted.targets
        self.every = ((1 << len(self.targets)) - 1) << 1        # every target of `required`
        self.ranges = holder.asks(required)                     # (holder value, low, high)
        # holder value -> values of `required` it moves with
        rows = [0] + [self.every] * len(holder.needs)
        for a, low, high in self.ranges:
            rows[a] &= self.run(low, high)
        self.rows = rows
        # The same seen from `required`: holder values enter and leave as their runs do.
        size = len(self.targets) + 2
        enter, leave = [0] * size, [0] * size
        for a, row in enumerate(rows):
            if row:
                start = (row & -row).bit_length() - 1
                enter[start] |= 1 << a
                leave[start + row.bit_count()] |= 1 << a
        columns, column = [0], 0
        for b in range(1, size - 1):
            column = (column | enter[b]) & ~leave[b]
            columns.append(column)
        self.columns = columns          # value of `required` -> holder moves that accept it
        self.row_tails = _tails(rows)
        self.column_tails = _tails(columns)
        self.down: dict[int, int] = {0: 0}      # holder moves -> union of their rows
        self.up: dict[int, int] = {0: 0}        # targets of `required` -> union of columns
        self.edges: list | None = None          # see accepts()
        self.accepted: dict[V, int] = {}
        self.stayed: dict[Needs, int] = {}

    def run(self, low, high) -> int:
        first = 0 if low is None else bisect_left(self.targets, low)
        last = len(self.targets) if high is None else bisect_left(self.targets, high)
        return ((1 << max(0, last - first)) - 1) << (first + 1)

    def accepts(self, version: V) -> int:
        """The holder moves that leave `required` at `version`."""
        found = self.accepted.get(version)
        if found is None:
            if self.edges is None:
                self._sweep()
            found = self.within[bisect_right(self.edges, version)]
            self.accepted[version] = found
        return found

    def _sweep(self) -> None:
        """For each stretch of versions of `required` between the edges of the ranges, the
        holder moves whose ranges all cover it."""
        unbounded = ((1 << len(self.rows)) - 1) & ~1            # moves that ask nothing
        spans: dict[int, tuple] = {}
        for a, low, high in self.ranges:
            if a in spans:                                      # both of two ranges
                first, last = spans[a]
                low = first if low is None or (first is not None and first > low) else low
                high = last if high is None or (last is not None and last < high) else high
            spans[a] = low, high
        enter: dict = {}
        leave: dict = {}
        for a, (low, high) in spans.items():
            unbounded &= ~(1 << a)
            if low is not None and high is not None and low >= high:
                continue
            if low is None:
                unbounded |= 1 << a             # in until `high`
            else:
                enter[low] = enter.get(low, 0) | 1 << a
            if high is not None:
                leave[high] = leave.get(high, 0) | 1 << a
        self.edges = sorted(enter.keys() | leave.keys())
        current = unbounded
        self.within = [current]
        for edge in self.edges:
            current = (current | enter.get(edge, 0)) & ~leave.get(edge, 0)
            self.within.append(current)

    def stay(self, needs: Needs) -> int:
        """The values of `required` for a holder that stays on a release asking `needs`:
        staying, or a target inside every range asked of it."""
        found = self.stayed.get(needs)
        if found is None:
            found = self.every
            for name, low, high in needs:
                if name == self.required:
                    found &= self.run(low, high)
            found = self.stayed[needs] = found | 1
        return found


def _tails(masks: list[int]) -> list[int]:
    """The union of the masks from each position on."""
    return list(accumulate(reversed(masks), or_))[::-1]


def _union(masks: list[int], tails: list[int], chosen: int) -> int:
    """The union of the masks at the positions set in `chosen`."""
    if not chosen:
        return 0
    if chosen + (chosen & -chosen) == 1 << len(masks):          # all from one position on
        return tails[(chosen & -chosen).bit_length() - 1]
    found = 0
    while chosen:
        low = chosen & -chosen
        chosen ^= low
        found |= masks[low.bit_length() - 1]
    return found


class _Config:
    """The requirement structure of deployments that run the same versions, as a constraint
    problem: one variable per tied package, its domain a set of values (see `_Link`)."""

    def __init__(self, running: dict, candidates: dict, tied: set, packages: dict,
                 requires: dict, links: dict) -> None:
        self.names = sorted(tied)
        self.index = {package: n for n, package in enumerate(self.names)}
        self.domains = []
        for package in self.names:
            domain = 1
            for target in candidates[package]:
                domain |= 2 << target
            self.domains.append(domain)
        # (holder, required, link, row of a holder that stays, moves that accept a required
        # package that stays)
        self.arcs: list[tuple] = []
        self.touching: list[list] = [[] for _ in self.names]
        for n, package in enumerate(self.names):
            group = packages[package]
            needs = requires.get((package, running[package]), ())
            asked = {required for required, _, _ in needs}
            asked |= group.ahead[bisect_right(group.targets, running[package])]
            for required in sorted(asked):
                m = self.index.get(required)
                if m is None:
                    continue
                link = links.get((package, required))
                if link is None:
                    link = links[package, required] = _Link(group, required, packages[required])
                arc = (n, m, link, link.stay(needs), link.accepts(running[required]))
                self.arcs.append(arc)
                self.touching[n].append(arc)
                self.touching[m].append(arc)
        self.solved: dict[tuple, tuple] = {}
        self.narrow(self.domains, range(len(self.names)))
        self.forced = self._forced()

    def _forced(self) -> list[int]:
        """For each variable, the variables that have to move when it does (itself included),
        following requirements that no single move and stay can meet, as a bit mask."""
        implies = [0] * len(self.names)
        for holder, required, _, stayed, accept in self.arcs:
            if not self.domains[holder] & ~1 & accept:
                implies[holder] |= 1 << required
            if not self.domains[required] & ~1 & stayed:
                implies[required] |= 1 << holder
        forced = []
        for n in range(len(self.names)):
            seen, rest = 1 << n, implies[n]
            while rest & ~seen:
                low = rest & ~seen & -(rest & ~seen)
                seen |= low
                rest |= implies[low.bit_length() - 1]
            forced.append(seen)
        return forced

    def least(self, n: int, fixed, free_mask: list) -> int:
        """At least this many new slots go into any set that moves variable `n` besides the
        `fixed` ones; NEVER when there is no such set. A set that cannot fit is not worth a
        search."""
        rest, count, domains = self.forced[n], 0, self.domains
        while rest:
            low = rest & -rest
            rest ^= low
            m = low.bit_length() - 1
            if m in fixed:
                continue
            if not domains[m] & ~1:
                return NEVER                # it would have to move and has nowhere to go
            if not domains[m] & free_mask[m] & ~1:
                count += 1
        return count

    def narrow(self, domains: list[int], changed) -> bool:
        """Drop every value without a partner across some requirement; False when a package
        is left with none."""
        waiting = list(changed)
        while waiting:
            for holder, required, link, stayed, accept in self.touching[waiting.pop()]:
                mine, theirs = domains[holder], domains[required]
                # The values of `required` that some value left to the holder goes with ...
                moves = mine & ~1
                support = link.down.get(moves)
                if support is None:
                    support = link.down[moves] = _union(link.rows, link.row_tails, moves)
                if mine & accept:
                    support |= 1
                if mine & 1:
                    support |= stayed
                support &= theirs
                if not support:
                    return False
                # ... and the holder's values that some value left to `required` goes with.
                targets = theirs & ~1
                keep = link.up.get(targets)
                if keep is None:
                    keep = link.up[targets] = _union(link.columns, link.column_tails, targets)
                if theirs & 1:
                    keep |= accept
                if theirs & stayed:
                    keep |= 1
                keep &= mine
                if not keep:
                    return False
                if keep != mine:
                    domains[holder] = keep
                    waiting.append(holder)
                if support != theirs:
                    domains[required] = support
                    waiting.append(required)
        return True

    @staticmethod
    def permits(arc: tuple, values: list) -> bool:
        holder, required, link, stayed, accept = arc
        a, b = values[holder], values[required]
        if not a:
            return bool(stayed >> b & 1)
        return bool((link.rows[a] >> b if b else accept >> a) & 1)

    def allows(self, moves: dict) -> bool:
        """Whether rule 3 holds with these {package: target} upgrades made and no others."""
        values = [0] * len(self.names)
        for package, target in moves.items():
            values[self.index[package]] = target + 1
        return all(self.permits(arc, values) for arc in self.arcs)

    def solve(self, fixed: dict, start: tuple, free_mask: list, budget: int, nodes: int):
        """(moves, nodes left, cut short): {variable: value} that rule 3 lets join the
        `fixed` moves and that contains `start`, taking at most `budget` new slots, or None.
        `free_mask[v]` marks the values of v whose slot is already paid."""
        question = (tuple(fixed.items()), start, tuple(free_mask), budget, nodes)
        answer = self.solved.get(question)
        if answer is None:
            answer = self.solved[question] = self._solve(fixed, start, free_mask, budget, nodes)
        return answer

    def _solve(self, fixed: dict, start: tuple, free_mask: list, budget: int,
               nodes: int):
        domains = self.domains[:]
        changed = []
        for n, a in (*fixed.items(), start):
            if not domains[n] >> a & 1:
                return None, nodes, False
            domains[n] = 1 << a
            changed.append(n)
        if not self.narrow(domains, changed):
            return None, nodes - 1, False
        stack = [(domains, -1, 0)]
        cut = False
        count = len(self.names)
        while stack:
            if nodes <= 0:
                return None, 0, True
            nodes -= 1
            domains, narrowed, value = stack.pop()
            if narrowed >= 0:
                domains = domains[:]
                domains[narrowed] = value
                if not self.narrow(domains, (narrowed,)):
                    continue
            cost = 0
            branch, width = -1, 1 << 30
            for n in range(count):
                domain = domains[n]
                if domain & 1 or n in fixed:
                    continue
                if not domain & free_mask[n]:
                    cost += 1
                if domain & (domain - 1) and domain.bit_count() < width:
                    branch, width = n, domain.bit_count()
            if cost > budget:
                cut = True
                continue
            if branch >= 0:
                domain = domains[branch]
                # The last pushed is looked at first: paid ones, then the newest. Each is
                # narrowed only when its turn comes.
                for preferred in (domain & ~free_mask[branch], domain & free_mask[branch]):
                    while preferred:
                        low = preferred & -preferred
                        preferred ^= low
                        stack.append((domains, branch, low))
                continue
            values = [0 if domain & 1 else domain.bit_length() - 1 for domain in domains]
            for arc in self.arcs:
                if not self.permits(arc, values):
                    holder, required = arc[0], arc[1]
                    stays = holder if not values[holder] else required
                    child = domains[:]
                    child[stays] &= ~1
                    if child[stays] and self.narrow(child, (stays,)):
                        stack.append((child, -1, 0))
                    break
            else:
                return ({n: a for n, a in enumerate(values) if a and n not in fixed},
                        nodes, cut)
        return None, nodes, cut


class _Unit:
    """A deployment with packages that requirements tie together: their upgrades have to be
    chosen together."""

    def __init__(self, deployment_id: str, deployment: Deployment, build,
                 weight: float) -> None:
        self.deployment_id = deployment_id
        self.criticality = deployment.criticality
        self.weight = weight                    # criticality, raised for rare windows
        self.build = build                      # () -> _Config, shared and made on demand
        self.config: _Config | None = None
        self.ceiling = 0.0                      # the most its exposures can be worth
        self.running = deployment.packages
        self.held: dict[P, tuple] = {}          # tied package -> its exposures
        self.accepted: dict[P, tuple] = {}      # tied package -> advisories accepted on it
        self.signature: tuple = ()
        self.chosen: dict[P, int] = {}          # package -> target, decided
        self.stamp = 0                          # changes when `chosen` does

    def key(self, package: P, target: int) -> tuple:
        return (self.deployment_id, package) if package[0] == PLAIN else (package, target)

    def fixed(self) -> dict:
        """The moves decided so far, as {variable: value}."""
        index = self.config.index
        return {index[package]: target + 1 for package, target in self.chosen.items()}

    def free_mask(self, draft: _Draft) -> list:
        """For each variable, the values whose slot is already paid."""
        return [draft.shared.get(package, 0) for package in self.config.names]

    def moves(self, solution: dict) -> dict:
        return {self.config.names[n]: a - 1 for n, a in solution.items()}

    def totals(self, packages: dict, add: dict) -> tuple:
        """(closed less newly opened weight, held weight the moves leave open)."""
        gain = stuck = 0
        for package, target in add.items():
            held = self.held.get(package)
            if held is None:
                accepted = self.accepted.get(package)
                if accepted is None:
                    accepted = self.accepted[package] = packages[package].accepted(
                        self.running[package])
                gain -= packages[package].opened(target, accepted)
            else:
                _, gains, kept = packages[package].effect(held, self.accepted[package])
                gain += gains[target]
                stuck += kept[target]
        return gain, stuck

    def value(self, gain: int, stuck: int) -> float:
        """What moves are worth, as for a single target."""
        if gain > 0:
            return gain * gain / (gain + stuck) * self.weight
        return gain * self.criticality


def _within(version, low, high) -> bool:
    return version is not None and (low is None or version >= low) and \
        (high is None or version < high)


def _tied(deployment: Deployment, packages: dict, requires: dict) -> tuple[set, dict]:
    """(packages requirements tie together, targets each package may move to) for one
    deployment."""
    running = deployment.packages
    tied: set = set()
    candidates: dict = {}
    for package, version in running.items():
        for required, _, _ in requires.get((package, version), ()):
            if required in running:
                tied.add(package)
                tied.add(required)
    for package, version in running.items():
        group = packages[package]
        first = bisect_right(group.targets, version)
        newer = range(first, len(group.targets))
        ahead = group.ahead[first]
        if ahead:
            tied.add(package)
        if all(required in running for required in ahead):
            candidates[package] = newer
            tied.update(ahead)
            continue
        found = []
        for target in newer:
            needs = group.needs[target]
            if needs:
                if any(required not in running for required, _, _ in needs):
                    continue                # never allowed here
                tied.update(required for required, _, _ in needs)
            found.append(target)
        candidates[package] = found
    return tied, candidates


class _Search:
    """Greedy choice by what each new slot adds, over single upgrades, shared releases and
    sets of upgrades that go together."""

    def __init__(self, draft: _Draft, packages: dict, stop: float | None = None) -> None:
        self.draft = draft
        self.packages = packages
        self.stop = stop                        # time.monotonic() after which not to rank
        self.queue: list = []
        self.serial = 0
        self.shared: dict[tuple, list] = {}     # (package, target) -> [(alike, value)]
        # A set of slot keys is a tuple in the order of its packages; `using` holds its sets in
        # the order they were first queued. Neither depends on the interpreter's hash seed.
        self.sets: dict[tuple, list] = {}       # slot keys -> [(unit, stamp, moves, value, order)]
        self.using: dict[tuple, dict] = {}      # slot key -> sets that need it
        self.frozen: dict[tuple, frozenset] = {}    # the same keys, for set arithmetic
        self.version = 0                        # changes when a choice is made
        self.known: dict[tuple, tuple] = {}     # keys -> (version, worth)
        self.nodes = PLAN_NODES
        self.arcs = PLAN_ARCS
        self.ranked: dict[tuple, list] = {}

    def takers(self, keys: tuple) -> list:
        """(unit, its moves) that paying `keys` would let through: every queued set of
        upgrades that then costs nothing more, the best compatible ones for each unit."""
        paid, found = self.draft.paid, {}
        candidates: dict = {}
        for key in keys:
            candidates.update(self.using.get(key, {}))
        wanted = self.frozen.get(keys) or frozenset(keys)
        for other in candidates:
            if wanted.issuperset(self.frozen[other].difference(paid)):
                for unit, stamp, add, value, order in self.sets[other]:
                    if stamp == unit.stamp and value > 0:
                        found.setdefault(unit, []).append((-value, order, add))
        chosen = []
        for unit in sorted(found, key=lambda u: u.deployment_id):
            moved: dict = {}
            for negated, _, add in sorted(found[unit], key=lambda f: f[:2]):
                # Each set was found on its own; two go together only if rule 3 still holds.
                if moved.keys().isdisjoint(add) and (
                        not moved or unit.config.allows({**unit.chosen, **moved, **add})):
                    moved.update(add)
                    chosen.append((unit, add, -negated))
        return chosen

    def worth(self, item: tuple) -> tuple[float, int]:
        """(value added, new slots needed)."""
        draft = self.draft
        if item[0] == 0:
            _, deployment_id, package, _, value = item
            return (0.0, 1) if (deployment_id, package) in draft.single else (value, 1)
        keys = item[1]
        known = self.known.get(keys)
        if known is not None and known[0] == self.version:
            return known[1]
        total = sum(value for _, _, value in self.takers(keys))
        for key in keys:
            for alike, value in self.shared.get(key, ()):
                if value > alike.gain:
                    total += alike.mass * (value - alike.gain)
        found = total, sum(key not in draft.paid for key in keys)
        self.known[keys] = self.version, found
        return found

    def push(self, item: tuple) -> None:
        if item[0] and sum(key not in self.draft.paid for key in item[1]) > self.draft.free:
            return
        worth, slots = self.worth(item)
        if worth > 0 and slots <= self.draft.free:
            self.serial += 1
            heappush(self.queue, (-worth / slots ** ALPHA if slots else -math.inf, self.serial, item))

    def completions(self, unit: _Unit, package: P, fixed: dict, decided: tuple) -> list:
        """(moves, gain, stuck) completing the most promising targets of one tied package."""
        config, packages = unit.config, self.packages
        held = unit.held[package]
        key = (id(config), decided, package, unit.signature)
        found = self.ranked.get(key)
        if found is not None:
            return found
        found = self.ranked[key] = []
        if self.nodes <= 0 or self.late():
            return found
        closing, gains, kept = packages[package].effect(held, unit.accepted[package])
        n = config.index[package]
        domain = config.domains[n]
        options = []
        for target in closing:
            if domain >> (target + 1) & 1:
                gain = gains[target]
                direct = gain * gain / (gain + kept[target]) if gain > 0 else gain
                options.append((direct, target))
        options.sort(reverse=True)
        free_mask = unit.free_mask(self.draft)
        if config.least(n, fixed, free_mask) > self.draft.free:
            return found
        for _, target in options[:RANK_TARGETS]:
            if self.late():
                break
            solution, left, _ = config.solve(fixed, (n, target + 1), free_mask, self.draft.free,
                                             RANK_NODES)
            self.nodes -= RANK_NODES - left + 1
            if solution is not None:
                add = unit.moves(solution)
                found.append((add, *unit.totals(packages, add)))
        return found

    def late(self) -> bool:
        return self.stop is not None and time.monotonic() > self.stop

    def offer(self, unit: _Unit) -> dict:
        """Queue the sets of upgrades that would close something on one deployment; returns
        their slot keys."""
        paid = self.draft.paid
        queued: dict = {}
        if unit.config is None:
            if self.nodes <= 0 or self.arcs <= 0 or self.late():
                return queued
            unit.config = unit.build()
            self.arcs -= len(unit.config.arcs)
        fixed = unit.fixed()
        decided = tuple(sorted(fixed.items()))
        for package in unit.held:
            if package in unit.chosen:
                continue
            for add, gain, stuck in self.completions(unit, package, fixed, decided):
                value = unit.value(gain, stuck)
                if value <= 0:
                    continue
                keys = tuple(unit.key(p, t) for p, t in sorted(add.items()))
                riders = self.sets.get(keys)
                if riders is None:
                    riders = self.sets[keys] = []
                    self.frozen[keys] = frozenset(keys)
                    for key in keys:
                        self.using.setdefault(key, {})[keys] = None
                riders.append((unit, unit.stamp, add, value, sorted(add.items())))
                queued[keys] = None
        return queued

    def take(self, unit: _Unit, add: dict) -> list:
        """Decide `add` for `unit`; returns the slot keys that were newly paid."""
        new = [key for key in (unit.key(p, t) for p, t in sorted(add.items()))
               if self.draft.pay(key)]
        unit.chosen.update(add)
        unit.stamp += 1
        return new

    def run(self) -> None:
        draft, queue = self.draft, self.queue
        while queue and not self.late():
            _, _, item = heappop(queue)
            worth, slots = self.worth(item)
            if worth <= 0 or slots > draft.free:
                continue
            priority = worth / slots ** ALPHA if slots else math.inf
            if queue and priority < -queue[0][0]:
                self.serial += 1
                heappush(queue, (-priority, self.serial, item))
                continue
            if item[0] == 0:
                draft.add_single(item[1], item[2], item[3])
                self.version += 1
                continue
            keys = item[1]
            takers = self.takers(keys)
            new = []
            for key in keys:
                for alike, value in self.shared.get(key, ()):
                    if value > alike.gain and draft.move(alike, key[1], value):
                        new.append(key)
            moved = {}
            for unit, add, _ in takers:
                new += self.take(unit, add)
                moved[unit] = None
            self.version += 1
            stale = {}
            for key in new:
                if key in self.shared:
                    stale[(key,)] = None
                stale.update(self.using.get(key, {}))
            for unit in moved:
                stale.update(self.offer(unit))
            for other in stale:
                self.push((1, other))


def _choose(draft: _Draft, packages: dict, singles: list[tuple], groups: list[_Alike],
            units: list[_Unit], deadline: float | None) -> None:
    """Choose what takes the slots. `singles` are (-value, deployment, package, version) for
    plain upgrades, `groups` the shared pairs, `units` the tied deployments."""
    search = _Search(draft, packages, None if deadline is None else deadline + RANK_GRACE)
    end = None if deadline is None else deadline + FILL_GRACE
    for alike in groups:
        for target, value in reversed(alike.scores):        # equal worth: the newer first
            if value > 0:
                search.shared.setdefault((alike.package, target), []).append((alike, value))
    # 1. Greedy by what each slot adds; an item that costs no slot is taken at once.
    for negated, deployment_id, package, version in singles:
        search.push((0, deployment_id, package, version, -negated))
    queued = {(key,): None for key in search.shared}
    for unit in sorted(units, key=lambda u: (-u.ceiling, u.deployment_id)):
        queued.update(search.offer(unit))
    for keys in queued:
        if search.late():
            break
        search.push((1, keys))
    search.run()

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
        if draft.free <= 0:
            break
        if package[0] == PLAIN:
            draft.add_single(deployment_id, package, version)
            continue
        alike = groups[number]
        paid = [(value, target) for target, value in alike.scores
                if (package, target) in draft.paid]
        value, target = max(paid) if paid else _best(alike.scores)    # a paid one is free
        draft.move(alike, target, value)

    # Sets of upgrades: taking one can make room for another (a shared release now paid, a
    # requirement now met), so look again until nothing more fits.
    open_units = [(unit, sorted(unit.held)) for unit in units if unit.held]
    failed: set = set()
    progress = True
    while progress and draft.free > 0:
        progress = False
        for unit, names in open_units:
            if draft.free <= 0 or (end is not None and time.monotonic() > end):
                progress = False
                break
            fixed = None                    # read again after every change
            for package in names:
                if package in unit.chosen:
                    continue
                if draft.free <= 0:
                    break
                if fixed is None:
                    if unit.config is None:
                        unit.config = unit.build()
                    config = unit.config
                    fixed = unit.fixed()
                    decided = tuple(sorted(fixed.items()))
                    free_mask = unit.free_mask(draft)
                n = config.index[package]
                if config.least(n, fixed, free_mask) > draft.free:
                    continue
                domain = config.domains[n]
                closing, _, _ = packages[package].effect(unit.held[package],
                                                         unit.accepted[package])
                for target in reversed(closing):
                    a = target + 1
                    if not domain >> a & 1:
                        continue
                    never = (id(config), decided, n, a)
                    not_now = (never, len(draft.paid))
                    if never in failed or not_now in failed:
                        continue
                    solution, _, cut = config.solve(fixed, (n, a), free_mask, draft.free,
                                                    FILL_NODES)
                    if solution is not None:
                        add = unit.moves(solution)
                        cost = sum(unit.key(p, t) not in draft.paid for p, t in add.items())
                        if cost <= draft.free:
                            search.take(unit, add)
                            progress = True
                            fixed = None
                            break
                    failed.add(not_now if cut else never)


def plan(day: int, slots: int, deployments: dict[str, Deployment],
         releases: dict[P, tuple[V, ...]], advisories: dict[str, Advisory],
         fix_by: dict[tuple[str, str], int], requires: dict | None = None) -> list[Upgrade]:
    """The upgrades for `day`.

    `releases[package]` holds the releases that may be planned, ascending; `fix_by` has one
    entry per open exposure, keyed (deployment_id, advisory_id); `requires[package, version]`
    lists what a release requires. No input is changed.
    """
    if slots <= 0:
        return []
    requires = requires or {}
    weekday = day % 7
    patchable = {deployment_id for deployment_id, deployment in deployments.items()
                 if weekday in deployment.windows}
    package_of = {advisory_id: advisory.package for advisory_id, advisory in advisories.items()}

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

    edges: dict[P, set] = {}
    needs: dict[P, dict] = {}
    for (holder, version), wanted in requires.items():
        if wanted:
            needs.setdefault(holder, {})[version] = wanted
            for required, low, high in wanted:
                edges.setdefault(required, set()).update(e for e in (low, high) if e is not None)
    wanted = {package for _, package in held}
    exposed = sorted({deployment_id for deployment_id, _ in held})
    if requires:
        for deployment_id in exposed:
            wanted.update(deployments[deployment_id].packages)
    members: dict[P, list[tuple[str, Advisory]]] = {package: [] for package in wanted}
    for advisory_id in sorted(advisories):
        advisory = advisories[advisory_id]
        if advisory.package in wanted:
            members[advisory.package].append((advisory_id, advisory))
    forecast = _Forecast()
    packages = {package: _Package(releases.get(package, ()), members[package], forecast,
                                  edges.get(package, frozenset()), needs.get(package, {}))
                for package in sorted(wanted)}
    unreported = getattr(releases, "unreported", ())
    factors = {deployment_id: _wait(day, deployments[deployment_id].windows) ** WAIT_POWER
               * (UNREPORTED_WEIGHT if deployment_id in unreported else 1.0)
               for deployment_id in patchable}

    tied: dict[str, set] = {}
    units: list[_Unit] = []
    shapes: dict[tuple, tuple] = {}         # running versions -> (tied, candidates)
    made: dict[tuple, _Config] = {}
    links: dict[tuple[P, P], _Link] = {}

    def builder(running: tuple, deployment: Deployment):
        def build() -> _Config:
            config = made.get(running)
            if config is None:
                found, candidates = shapes[running]
                config = made[running] = _Config(deployment.packages, candidates, found,
                                                 packages, requires, links)
            return config
        return build

    if requires:
        for deployment_id in exposed:
            deployment = deployments[deployment_id]
            running = tuple(sorted(deployment.packages.items()))
            shape = shapes.get(running)
            if shape is None:
                shape = shapes[running] = _tied(deployment, packages, requires)
            found = shape[0]
            if not found:
                continue
            tied[deployment_id] = found
            unit = _Unit(deployment_id, deployment, builder(running, deployment),
                         deployment.criticality * factors[deployment_id])
            for package in sorted(found):
                exposures = held.get((deployment_id, package))
                if exposures:
                    exposures.sort()
                    unit.held[package] = tuple(exposures)
                    unit.accepted[package] = packages[package].accepted(
                        deployment.packages[package], tuple(a for a, _ in exposures))
                    table = packages[package].table
                    unit.ceiling += sum(table[a][late] for a, late in exposures) * unit.weight
            unit.signature = tuple(unit.held.items())
            units.append(unit)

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
        if package in tied.get(deployment_id, ()):
            continue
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
    _choose(draft, packages, singles, groups, units, getattr(releases, "deadline", None))

    upgrades = [Upgrade(deployment_id, package, version)
                for (deployment_id, package), version in draft.single.items()]
    upgrades += [Upgrade(deployment_id, alike.package,
                         packages[alike.package].targets[alike.target])
                 for alike in groups if alike.target >= 0 for deployment_id in alike.members]
    upgrades += [Upgrade(unit.deployment_id, package, packages[package].targets[target])
                 for unit in units for package, target in sorted(unit.chosen.items())]
    upgrades += _ride_along(deployments, patchable, packages, draft, requires, upgrades)
    if tied and deps is not None and isinstance(releases, deps.Shared):
        upgrades += _close_gaps(slots, deployments, releases, advisories, fix_by, requires,
                                units, upgrades)
    return upgrades


def _close_gaps(slots: int, deployments: dict[str, Deployment], releases, advisories: dict,
                fix_by: dict, requires: dict, units: list[_Unit],
                upgrades: list[Upgrade]) -> list[Upgrade]:
    """While a slot is free, ask `deps.bundle` about every open pair of a tied deployment left
    out of the plan, as the service's check will, and add what it finds. `units` holds only
    deployments that may be patched today. A search that gives up says nothing: the pair is
    left to the check."""
    chosen: dict[str, dict] = {}
    paid: set = set()                   # shared releases that have their slot
    taken = 0
    for upgrade in upgrades:
        chosen.setdefault(upgrade.deployment_id, {})[upgrade.package] = upgrade.version
        if upgrade.package[0] == PLAIN:
            taken += 1
        else:
            paid.add((upgrade.package, upgrade.version))
    found: list[Upgrade] = []
    tied = {unit.deployment_id: unit for unit in units}
    # Deployments that run the same versions get the same answers, so each question is put once.
    inventories: dict[str, tuple] = {}
    refused: set = set()                # asked and answered "no set", since the last addition
    for count, (deployment_id, advisory_id) in enumerate(fix_by):
        if taken + len(paid) >= slots or (count & 63 == 0 and releases.expired()):
            break
        unit = tied.get(deployment_id)
        if unit is None:
            continue
        advisory = advisories[advisory_id]
        package = advisory.package
        mine = chosen.get(deployment_id, {})
        config = unit.config
        if package not in unit.held or package in mine:
            continue
        if config is not None:          # a set that needs more slots than are left is no set
            moved = {config.index[other] for other in mine if other in config.index}
            # Only a plain package is sure to take a slot: a shared release may be paid.
            free_mask = [0 if other[0] == PLAIN else -1 for other in config.names]
            if config.least(config.index[package], moved, free_mask) > slots - taken - len(paid):
                continue
        running = deployments[deployment_id].packages
        targets = tuple(version for version in releases.get(package, ())
                        if version > running[package]
                        and not any(_within(version, low, high) for low, high in advisory.ranges))
        if not targets:
            continue
        inventory = inventories.get(deployment_id)
        if inventory is None:
            inventory = inventories[deployment_id] = tuple(sorted(running.items()))
        question = (inventory, tuple(sorted(mine.items())), package, targets)
        if question in refused:
            continue
        try:
            added = deps.bundle(running, mine, package, targets, releases, requires, paid,
                                slots - taken - len(paid))
        except deps.SearchLimit:
            continue
        if added is None:
            refused.add(question)
            continue
        refused.clear()
        for moved, version in sorted(added.items()):
            chosen.setdefault(deployment_id, {})[moved] = version
            if moved[0] == PLAIN:
                taken += 1
            else:
                paid.add((moved, version))
            found.append(Upgrade(deployment_id, moved, version))
    return found


def _ride_along(deployments: dict[str, Deployment], patchable: set[str],
                packages: dict[P, _Package], draft: _Draft, requires: dict,
                upgrades: list[Upgrade]) -> list[Upgrade]:
    """Further upgrades to paid releases that no advisory covers: they cost no slot. Taken only
    where the requirements still hold with the deployment's other upgrades."""
    clean: dict[P, list[V]] = {}
    for package, paid in sorted(draft.shared.items()):
        group = packages[package]
        for target, version in enumerate(group.targets):
            if paid >> (target + 1) & 1 and group.clean[target]:
                clean.setdefault(package, []).append(version)
    if not clean:
        return []
    moves: dict[str, dict] = {}
    for upgrade in upgrades:
        moves.setdefault(upgrade.deployment_id, {})[upgrade.package] = upgrade.version
    found = []
    for deployment_id in sorted(patchable):
        running = deployments[deployment_id].packages
        mine = dict(moves.get(deployment_id, {}))
        for package, version in sorted(running.items()):
            options = clean.get(package)
            if not options or package in mine or options[-1] <= version:
                continue
            for target in reversed(options):
                if target <= version:
                    break
                trial = {**mine, package: target}
                if not requires or _holds_after(running, trial, requires):
                    mine = trial
                    found.append(Upgrade(deployment_id, package, target))
                    break
    return found


def _holds_after(running: dict[P, V], changes: dict[P, V], requires: dict) -> bool:
    """Rule 3: with all of `changes` made, every requirement of an upgraded package and on an
    upgraded package holds."""
    after = {**running, **changes}
    return all(_within(after.get(required), low, high)
               for package, version in after.items()
               for required, low, high in requires.get((package, version), ())
               if package in changes or required in changes)
