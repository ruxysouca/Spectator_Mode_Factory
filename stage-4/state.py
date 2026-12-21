"""The in-memory world of the service and the one function that changes it.

Every accepted request becomes an *event* (a plain JSON object). `State.apply` is the only
code that mutates the state, and it is used both for live requests and for rebuilding the
state from the durable log, so a restarted or imported service is the same service.

Time. Every event gets a sequence number `seq` (the order the service accepted it) and a
knowledge day `K`, the highest accepted day once the event is in. An event takes effect at
the moment `(day, seq)`, and moments are ordered as tuples. Only a scan can carry a day below
the highest accepted day (a late scan, at most 14 days behind), so every other event
is at the tail of the timeline and a late scan is the one thing that rewrites history. Its
deployment is rebuilt from the day of the scan on (`_late_scan`).

What a read at `as_of` day `t` shows is what holds at the end of `t`, as the service knows it
now. A read with `known` day `k` shows it as the service knew it after the last event with
`K <= k`: the live state without the late scans and the flags dated after `k` (`_view`).
Those views never change once `k` is below the highest accepted day, so they are cached.
"""
from __future__ import annotations

import bisect
from collections import OrderedDict

from deps import via
from vers import fix_days, inside, parse

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
LATE_WINDOW = 14

_KEEP = object()
_EMPTY: dict = {}
_NONE = frozenset()


class StateError(Exception):
    """An event does not fit the state (only possible for a corrupt log or import)."""


def _by_day(item):
    return item[0]


class Dep:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "pkgs", "last_scan_day",
                 "freezes", "via", "scans", "crit_hist", "win_hist", "eps", "open", "live")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.pkgs: dict[tuple, tuple] = {}        # (ecosystem, package) -> (text, version key)
        self.last_scan_day = None
        self.freezes: list[tuple] = []            # [(from, until)]
        self.via: dict[tuple, tuple] = {}         # package -> names of the top-level packages
        # Every scan, in moment order: (day, seq, pkgs). What the deployment looked like, for
        # reads of the past: (day, value) in day order, the value in force from the end of
        # that day.
        self.scans: list[tuple] = []
        self.crit_hist: list[tuple] = [(0, criticality)]
        self.win_hist: list[tuple] = [(0, tuple(windows))]
        self.eps: dict[str, list] = {}            # advisory -> its exposures, oldest first
        self.open: dict[str, "Exposure"] = {}     # advisory -> the exposure that holds now
        self.live = True

    def frozen_on(self, day: int) -> bool:
        for start, until in self.freezes:
            if start <= day <= until:
                return True
        return False

    def record(self) -> dict:
        return {
            "deployment_id": self.deployment_id, "team_id": self.team_id,
            "criticality": self.criticality, "windows": list(self.windows),
            "packages": [{"ecosystem": p[0], "package": p[1], "version": self.pkgs[p][0]}
                         for p in sorted(self.pkgs)],
            "last_scan_day": self.last_scan_day,
        }

    @staticmethod
    def _at(history, day):
        """The value in force at the end of `day` (the history starts at day 0)."""
        return history[bisect.bisect_right(history, day, key=_by_day) - 1][1]

    def crit_at(self, day: int) -> int:
        history = self.crit_hist
        if len(history) == 1:
            return history[0][1]
        return history[bisect.bisect_right(history, day, key=_by_day) - 1][1]

    def record_at(self, day: int) -> dict:
        """The deployment as it stood at the end of `day`: the last scan up to then."""
        i = bisect.bisect_right(self.scans, day, key=_by_day) - 1
        scan_day, pkgs = (self.scans[i][0], self.scans[i][2]) if i >= 0 else (None, {})
        return {
            "deployment_id": self.deployment_id, "team_id": self.team_id,
            "criticality": self._at(self.crit_hist, day),
            "windows": list(self._at(self.win_hist, day)),
            "packages": [{"ecosystem": p[0], "package": p[1], "version": pkgs[p][0]}
                         for p in sorted(pkgs)],
            "last_scan_day": scan_day,
        }


class Lane:
    """A deployment's exposures as they were in some other view of the past: the same
    fields as `Dep` that a rebuild needs."""
    __slots__ = ("pkgs", "via", "eps", "open", "live")

    def __init__(self):
        self.pkgs: dict = {}
        self.via: dict = {}
        self.eps: dict[str, list] = {}
        self.open: dict[str, "Exposure"] = {}
        self.live = False


class Adv:
    __slots__ = ("advisory_id", "ecosystem", "package", "pk", "ranges", "ranges_t", "severity",
                 "likelihood", "published_day", "exploited_day", "amended_day", "withdrawn_day",
                 "rev_keys", "rev_days", "rev_sev", "rev_rng")

    def __init__(self, advisory_id, ecosystem, package, ranges, severity, likelihood,
                 published_day, seq):
        self.advisory_id = advisory_id
        self.ecosystem = ecosystem
        self.package = package
        self.pk = (ecosystem, package)
        self.ranges = ranges                       # as given: [{"introduced", "fixed"}]
        self.ranges_t = self.keys_of(ecosystem, ranges)
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None                  # the day exploitation began, once flagged
        self.amended_day = None
        self.withdrawn_day = None
        # What the advisory said from each of its moments on: publication, amendments and
        # withdrawal (ranges None: it covers nothing).
        self.rev_keys = [(published_day, seq)]
        self.rev_days = [published_day]
        self.rev_sev = [severity]
        self.rev_rng = [self.ranges_t]

    @staticmethod
    def keys_of(ecosystem, ranges):
        return tuple(
            (None if r["introduced"] is None else parse(ecosystem, r["introduced"]),
             None if r["fixed"] is None else parse(ecosystem, r["fixed"])) for r in ranges)

    def revise(self, day, seq, ranges_t, severity) -> None:
        self.rev_keys.append((day, seq))
        self.rev_days.append(day)
        self.rev_sev.append(severity)
        self.rev_rng.append(ranges_t)

    def severity_at(self, day: int) -> int:
        days = self.rev_days
        if len(days) == 1 or day >= days[-1]:
            return self.rev_sev[-1]
        return self.rev_sev[bisect.bisect_right(days, day) - 1]

    def record(self) -> dict:
        return {
            "advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in self.ranges],
            "severity": self.severity, "likelihood": self.likelihood,
            "published_day": self.published_day, "exploited_day": self.exploited_day,
            "amended_day": self.amended_day, "withdrawn_day": self.withdrawn_day,
        }


class Exposure:
    """One stretch of time in which a deployment is exposed to an advisory: from the day its
    first moment (`opened_day`) until the day of the moment it stopped (`closed_day`)."""
    __slots__ = ("ecosystem", "package", "version", "via", "opened_day", "closed_day", "hist")

    def __init__(self, ecosystem, package, version, via, opened_day):
        self.ecosystem, self.package, self.version = ecosystem, package, version
        self.via = via                             # names of the top-level packages
        self.opened_day = opened_day
        self.closed_day = None                     # the day it stopped holding
        self.hist = None      # None until version or via change: [(day, version, via)]

    def at(self, day: int):
        """(version, via) at the end of `day`, which is inside the exposure's life."""
        hist = self.hist
        if hist is None:
            return self.version, self.via
        entry = hist[bisect.bisect_right(hist, day, key=_by_day) - 1]
        return entry[1], entry[2]

    def shown_on(self, day: int) -> bool:
        return self.opened_day <= day and (self.closed_day is None or self.closed_day > day)

    def copy(self) -> "Exposure":
        other = Exposure(self.ecosystem, self.package, self.version, self.via, self.opened_day)
        other.closed_day = self.closed_day
        other.hist = None if self.hist is None else list(self.hist)
        return other


def accepted_until(entry, day: int):
    """The highest `until` of the acceptances covering `day`, or None. `entry` holds the
    acceptances' `from` days, the running maximum of their `until` days, and the pairs."""
    froms, highest, _ = entry
    i = bisect.bisect_right(froms, day) - 1
    if i >= 0 and highest[i] >= day:
        return highest[i]
    return None


class View:
    """What the service knew at the end of day `known`, for reads of day `as_of` (<= known):
    the deployments rebuilt without the late scans that came after it, and the advisories
    whose exploit flag, sent after it, is not known yet."""
    __slots__ = ("excluded", "noflag", "state")

    def __init__(self, state, excluded, noflag):
        self.state, self.excluded, self.noflag = state, excluded, noflag

    def lane(self, dep_id):
        """The deployment as it was known (a `Lane`, built on first use), or None when no scan
        that came in after `known` changes it."""
        marks = self.excluded.get(dep_id)
        return None if marks is None else self.state.fork(dep_id, marks)


class State:
    def __init__(self, reset: dict):
        self.reset_body = reset
        self.hw = 0                                   # highest accepted day
        self.seq = 0                                  # events applied so far
        self.team_token = {t["team_id"]: t["token"] for t in reset["teams"]}
        self.role_token = {"feed": reset["feed_token"], "scanner": reset["scanner_token"],
                           "ops": reset["ops_token"]}
        self.held = set(self.team_token.values()) | set(self.role_token.values())
        self.tokens: dict[str, tuple] = {}
        self._index_tokens()
        self.deps = {d["deployment_id"]: Dep(d["deployment_id"], d["team_id"], d["criticality"],
                                             d["windows"]) for d in reset["deployments"]}
        # A package is (ecosystem, name). Releases: version key -> text as released.
        self.rel_text: dict[tuple, dict] = {}
        self.rel_sorted: dict[tuple, list] = {}       # every release key, ascending (yanked too)
        self.yanked: dict[tuple, set] = {}            # package -> yanked version keys
        self.advs: dict[str, Adv] = {}
        self.adv_by_pkg: dict[tuple, list] = {}
        self.running: dict[tuple, set] = {}           # package -> deployment ids running it
        # what each release requires: (package, version key) -> ((package, low, high), ...)
        self.req: dict[tuple, tuple] = {}
        # Open exposures (those that hold now), indexed several ways:
        self.exp: dict[tuple, Exposure] = {}          # (deployment, advisory) -> exposure
        self.fix_by: dict[tuple, int] = {}            # (deployment, advisory) -> fix-by day now
        self.dep_exp: dict[str, dict] = {}            # deployment -> {advisory -> Exposure}
        self.adv_exp: dict[str, set] = {}             # advisory -> deployments exposed to it
        self.adv_deps: dict[str, set] = {}            # advisory -> deployments ever exposed
        self.ever: dict[str, dict] = {}               # ecosystem -> deployment -> advisories it was ever exposed to
        self.dep_order = sorted(self.deps)            # deployment ids in spec §9 order
        self.team_deps: dict[str, list] = {}
        for dep_id in self.dep_order:
            self.team_deps.setdefault(self.deps[dep_id].team_id, []).append(dep_id)
        self.acc: dict[tuple, list] = {}              # (deployment, advisory) -> acceptances
        self.plans: dict[int, tuple] = {}   # day -> (slots, [(dep, ecosystem, pkg, version)])
        # The summary: for each day, how the totals change from the end of it on.
        self.deltas: dict[int, list] = {}
        self._sums = None
        self.bulk = False                             # a log is being replayed (see `replay`)
        # What reads of a day known earlier need: the late scans and backdated flags, in the
        # order accepted, with the knowledge day each came in on.
        self.late_scans: list[tuple] = []             # (K, seq, deployment, day)
        self.late_K: list[int] = []
        # what each late scan changed of its deployment's exposures: (removed, added), each a
        # list of (deployment, advisory, opened, closed); and the longest any came in late
        self.late_recs: list[tuple] = []
        self.max_lag = 0
        self.flags_back: list[tuple] = []             # (K, advisory, since)
        self.flag_K: list[int] = []
        self.views: OrderedDict = OrderedDict()
        self.lanes: OrderedDict = OrderedDict()
        self.known_sums: OrderedDict = OrderedDict()
        # Floors set by an import of an older format (see service._import).
        self.floor = 0                                # earliest day `as_of` may name
        self.scan_floor = 0                           # earliest day a scan may carry
        self.known_floor = 0                          # earliest day `known` may name

    # ---- tokens --------------------------------------------------------------------------

    def _index_tokens(self) -> None:
        self.tokens = {tok: ("team", tid) for tid, tok in self.team_token.items()}
        for role, tok in self.role_token.items():
            self.tokens[tok] = (role,)

    # ---- the summary as a sum of pieces over time ---------------------------------------------

    def _eval(self, dep, adv, opened, acc, t, exploited_day):
        """(1, overdue, exploited, risk) of an exposure opened on `opened`, on day `t`."""
        sev = adv.severity_at(t)
        crit = dep.crit_at(t)
        accepted = acc is not None and accepted_until(acc, t) is not None
        exploited = exploited_day is not None and exploited_day <= t
        over = t > opened + fix_days(sev) and not accepted
        if accepted:
            risk = 0
        else:
            risk = crit * sev
            if exploited:
                risk *= EXPLOITED_FACTOR
            if over:
                risk *= OVERDUE_FACTOR
        return (1, 1 if over else 0, 1 if exploited else 0, risk)

    def _contrib(self, dep_id, adv, ep, sign, closed=_KEEP) -> None:
        """Add (sign 1) or take away (-1) what `ep` adds to the summary of each day."""
        self._span(dep_id, adv, ep.opened_day, ep.closed_day if closed is _KEEP else closed, sign)

    def _span(self, dep_id, adv, opened, closed_day, sign) -> None:
        """What an exposure open from day `opened` until day `closed_day` (None: still open)
        adds to the summary of each day: the points where its overdue state, weight or
        acceptance change, and its end."""
        if self.bulk or (closed_day is not None and closed_day <= opened):
            return
        dep = self.deps[dep_id]
        acc = self.acc.get((dep_id, adv.advisory_id))
        xd = adv.exploited_day
        points = {opened}

        def add(day):
            if opened < day and (closed_day is None or day < closed_day):
                points.add(day)
        if len(adv.rev_days) > 1:
            for day in adv.rev_days[1:]:
                add(day)
        for sev in set(adv.rev_sev):
            add(opened + fix_days(sev) + 1)
        for day, _ in dep.crit_hist[1:]:
            add(day)
        if xd is not None:
            add(xd)
        if acc is not None:
            for start, until in acc[2]:
                add(start)
                add(until + 1)
        deltas = self.deltas
        previous = (0, 0, 0, 0)
        for day in sorted(points):
            now = self._eval(dep, adv, opened, acc, day, xd)
            if now != previous:
                row = deltas.get(day)
                if row is None:
                    row = deltas[day] = [0, 0, 0, 0]
                row[0] += sign * (now[0] - previous[0])
                row[1] += sign * (now[1] - previous[1])
                row[2] += sign * (now[2] - previous[2])
                row[3] += sign * (now[3] - previous[3])
                previous = now
        if closed_day is not None:
            row = deltas.get(closed_day)
            if row is None:
                row = deltas[closed_day] = [0, 0, 0, 0]
            for i in range(4):
                row[i] -= sign * previous[i]
        self._sums = None

    def replay(self, events, check=None) -> None:
        """Apply a log (`check`, if given, is called on each event first). The summary is not
        kept up with each event: it is built once from the exposures at the end, which is
        what keeping it up comes to."""
        self.bulk = True
        try:
            for event in events:
                if check is not None:
                    check(event)
                self.apply(event)
        finally:
            self.bulk = False
        self.deltas = {}
        for dep_id, dep in self.deps.items():
            for advisory_id, lst in dep.eps.items():
                adv = self.advs[advisory_id]
                for ep in lst:
                    self._span(dep_id, adv, ep.opened_day, ep.closed_day, 1)
        self._sums = None

    def _prefix(self):
        if self._sums is None:
            days = sorted(self.deltas)
            total = [0, 0, 0, 0]
            sums = []
            for day in days:
                row = self.deltas[day]
                for i in range(4):
                    total[i] += row[i]
                sums.append(tuple(total))
            self._sums = (days, sums)
        return self._sums

    def _total(self, day: int) -> tuple:
        days, sums = self._prefix()
        i = bisect.bisect_right(days, day) - 1
        return sums[i] if i >= 0 else (0, 0, 0, 0)

    # ---- exposures -----------------------------------------------------------------------

    @staticmethod
    def _rng_at(adv, key):
        """The ranges an advisory has at moment `key` (None: it covers nothing then)."""
        keys = adv.rev_keys
        if keys[-1] < key:
            return adv.rev_rng[-1]
        i = bisect.bisect_left(keys, key) - 1
        return adv.rev_rng[i] if i >= 0 else None

    def _open_ep(self, lane, dep_id, adv, text, day, mode) -> Exposure:
        """mode 0: only the lane; 1: and the indexes of open exposures; 2: and the summary."""
        ep = Exposure(adv.ecosystem, adv.package, text, lane.via.get(adv.pk, ()), day)
        advisory_id = adv.advisory_id
        lst = lane.eps.get(advisory_id)
        if lst is None:
            lane.eps[advisory_id] = [ep]
        else:
            lst.append(ep)
        lane.open[advisory_id] = ep
        if lane.live:
            self.adv_deps.setdefault(advisory_id, set()).add(dep_id)
            self.ever.setdefault(adv.ecosystem, {}).setdefault(dep_id, set()).add(advisory_id)
            if mode:
                self._index(dep_id, adv, ep)
                if mode == 2:
                    self._contrib(dep_id, adv, ep, 1)
        return ep

    def _close_ep(self, lane, dep_id, adv, day, mode) -> None:
        ep = lane.open.pop(adv.advisory_id)
        if lane.live and mode == 2:
            self._contrib(dep_id, adv, ep, -1)
        ep.closed_day = day
        if lane.live and mode:
            self._unindex(dep_id, adv.advisory_id)
            if mode == 2:
                self._contrib(dep_id, adv, ep, 1)

    def _index(self, dep_id, adv, ep) -> None:
        key = (dep_id, adv.advisory_id)
        self.exp[key] = ep
        self.fix_by[key] = ep.opened_day + fix_days(adv.severity)
        self.dep_exp[dep_id] = self.deps[dep_id].open
        self.adv_exp.setdefault(adv.advisory_id, set()).add(dep_id)

    def _unindex(self, dep_id, advisory_id) -> None:
        key = (dep_id, advisory_id)
        self.exp.pop(key, None)
        self.fix_by.pop(key, None)
        exposed = self.adv_exp.get(advisory_id)
        if exposed is not None:
            exposed.discard(dep_id)
        if not self.deps[dep_id].open:
            self.dep_exp.pop(dep_id, None)

    # one moment of a deployment: a scan, or a change to an advisory

    def _scan_moment(self, lane, dep_id, day, key, new, mode) -> None:
        """The deployment now runs `new`. Only the exposures to advisories of a package whose
        version, or the packages that reach it, changed can differ from what they were."""
        old, old_via = lane.pkgs, lane.via
        if new is old:
            return
        lane.pkgs = new
        lane.via = new_via = via({pk: value[1] for pk, value in new.items()}, self.req)
        changed = {pk for pk in old if pk not in new}
        for pk, value in new.items():
            was = old.get(pk)
            if (was is not value and was != value) or old_via.get(pk) != new_via[pk]:
                changed.add(pk)
        held = lane.open
        advs = self.advs
        by_pkg = self.adv_by_pkg
        if held:
            for pk in changed:
                now = new.get(pk)
                for advisory_id in by_pkg.get(pk, ()):
                    if advisory_id not in held:
                        continue
                    adv = advs[advisory_id]
                    ranges = self._rng_at(adv, key)
                    if now is not None and ranges is not None and inside(now[1], ranges):
                        self._set(held[advisory_id], day, now[0], new_via[pk])
                    else:
                        self._close_ep(lane, dep_id, adv, day, mode)
        for pk in changed:
            entry = new.get(pk)
            if entry is None:
                continue
            text, vt = entry
            for advisory_id in by_pkg.get(pk, ()):
                if advisory_id in held:
                    continue
                adv = advs[advisory_id]
                ranges = self._rng_at(adv, key)
                if ranges is not None and inside(vt, ranges):
                    self._open_ep(lane, dep_id, adv, text, day, mode)

    def _adv_moment(self, lane, dep_id, adv, ranges, day, mode) -> bool:
        """The advisory now has `ranges` (None: withdrawn). Whether the deployment's exposure
        to it opened or closed."""
        now = lane.pkgs.get(adv.pk)
        held = lane.open.get(adv.advisory_id)
        holds = now is not None and ranges is not None and inside(now[1], ranges)
        if holds and held is None:
            self._open_ep(lane, dep_id, adv, now[0], day, mode)
            return True
        if held is not None and not holds:
            self._close_ep(lane, dep_id, adv, day, mode)
            return True
        return False

    @staticmethod
    def _set(exposure, day, version, via_names) -> None:
        """The exposure now shows `version` and `via`; remember what it showed before."""
        if exposure.version == version and exposure.via == via_names:
            return
        hist = exposure.hist
        if hist is None:
            hist = exposure.hist = [(exposure.opened_day, exposure.version, exposure.via)]
        if hist[-1][0] == day:
            hist[-1] = (day, version, via_names)
        else:
            hist.append((day, version, via_names))
        exposure.version, exposure.via = version, via_names

    # ---- rebuilding a deployment from a day on -------------------------------------------------

    @staticmethod
    def _truncate(lane, from_day, copy):
        """Keep what holds at the end of the day before `from_day` of the deployment's
        exposures: the ones opened earlier, and the ones that were still open then (they
        open again). With `copy`, a fresh `Lane`; else `lane` itself."""
        eps, held = {}, {}
        for advisory_id, lst in lane.eps.items():
            keep = []
            for ep in lst:
                if ep.opened_day >= from_day:
                    continue
                if ep.closed_day is None or ep.closed_day >= from_day:
                    if copy:
                        ep = ep.copy()
                    ep.closed_day = None
                    hist = ep.hist
                    if hist is not None:
                        while hist[-1][0] >= from_day:
                            hist.pop()
                        ep.version, ep.via = hist[-1][1], hist[-1][2]
                    held[advisory_id] = ep
                keep.append(ep)
            if keep:
                eps[advisory_id] = keep
        target = Lane() if copy else lane
        target.eps, target.open = eps, held
        return target

    def _replay(self, lane, dep_id, scans, from_day, mode) -> None:
        """Process every moment of the deployment from day `from_day` on, in order: `scans`
        (the deployment's scans, in moment order) and the changes of the advisories of the
        packages it runs. `lane` holds what held at the end of the day before."""
        lo = bisect.bisect_left(scans, from_day, key=_by_day)
        if lo:
            lane.pkgs = scans[lo - 1][2]
            lane.via = via({pk: value[1] for pk, value in lane.pkgs.items()}, self.req)
        else:
            lane.pkgs, lane.via = {}, {}
        packages = set(lane.pkgs)
        for scan in scans[lo:]:
            packages.update(scan[2])
        moments = [(scan[0], scan[1], 0, scan[2], None, None) for scan in scans[lo:]]
        for pk in packages:
            for advisory_id in self.adv_by_pkg.get(pk, ()):
                adv = self.advs[advisory_id]
                keys = adv.rev_keys
                for i in range(bisect.bisect_left(keys, (from_day, -1)), len(keys)):
                    moments.append((keys[i][0], keys[i][1], 1, adv, adv.rev_rng[i], None))
        moments.sort(key=lambda m: (m[0], m[1]))
        for day, seq, kind, subject, ranges, _ in moments:
            if kind == 0:
                self._scan_moment(lane, dep_id, day, (day, seq), subject, mode)
            else:
                self._adv_moment(lane, dep_id, subject, ranges, day, mode)

    def _late_scan(self, dep, new, day) -> None:
        """A scan dated before the highest accepted day: it takes its place among the
        deployment's scans and everything from its day on is worked out again."""
        dep_id = dep.deployment_id
        entry = (day, self.seq, new)
        bisect.insort(dep.scans, entry, key=_by_day)
        old_pkgs = dep.pkgs

        def touched():
            found = {}
            for advisory_id, lst in dep.eps.items():
                for ep in lst:
                    if ep.closed_day is None or ep.closed_day >= day or ep.opened_day >= day:
                        key = (advisory_id, ep.opened_day, ep.closed_day)
                        found[key] = found.get(key, 0) + 1
            return found
        before = touched()
        held = dict(dep.open)
        self._truncate(dep, day, False)
        self._replay(dep, dep_id, dep.scans, day, 0)
        for advisory_id, ep in held.items():          # only the exposures that are not the
            if dep.open.get(advisory_id) is not ep:   # same ones any more leave the indexes
                self._unindex(dep_id, advisory_id)
        for advisory_id, ep in dep.open.items():
            if held.get(advisory_id) is not ep:
                self._index(dep_id, self.advs[advisory_id], ep)
        if dep.open:
            self.dep_exp[dep_id] = dep.open
        after = touched()
        removed, added = [], []
        for key in before.keys() | after.keys():     # the summary is told only of the
            change = after.get(key, 0) - before.get(key, 0)   # exposures that changed
            if change:
                self._span(dep_id, self.advs[key[0]], key[1], key[2], change)
                (added if change > 0 else removed).extend(
                    [(dep_id, key[0], key[1], key[2])] * abs(change))
        self.late_recs.append((removed, added))
        self.max_lag = max(self.max_lag, self.hw - day)
        for pk in old_pkgs:
            if pk not in dep.pkgs:
                self.running[pk].discard(dep_id)
        for pk in dep.pkgs:
            self.running.setdefault(pk, set()).add(dep_id)
        dep.last_scan_day = dep.scans[-1][0]
        self.late_scans.append((self.hw, self.seq, dep_id, day))
        self.late_K.append(self.hw)

    # ---- the one mutation ----------------------------------------------------------------

    def apply(self, event: dict) -> None:
        day = event["day"]
        self.seq += 1
        late = event["t"] == "scan" and day < self.hw
        if day > self.hw:
            self.hw = day
        if event["t"] == "scan":
            self._apply_scan(event, late)
        else:
            getattr(self, "_apply_" + event["t"])(event)

    def _apply_release(self, ev) -> None:
        pk = (ev.get("ecosystem", "plain"), ev["package"])
        key = parse(pk[0], ev["version"])
        released = self.rel_text.setdefault(pk, {})
        if key in released:
            raise StateError("duplicate release")
        released[key] = ev["version"]
        bisect.insort(self.rel_sorted.setdefault(pk, []), key)
        requires = ev.get("requires")             # a stage-2 log has none: nothing is required
        if requires:
            self.req[(pk, key)] = tuple(
                ((pk[0], r["package"]),
                 None if r["range"]["introduced"] is None else parse(pk[0], r["range"]["introduced"]),
                 None if r["range"]["fixed"] is None else parse(pk[0], r["range"]["fixed"]))
                for r in requires)

    def _apply_yank(self, ev) -> None:
        pk = (ev.get("ecosystem", "plain"), ev["package"])
        key = parse(pk[0], ev["version"])
        if key not in self.rel_text.get(pk, ()):
            raise StateError("yank of an unreleased version")
        gone = self.yanked.setdefault(pk, set())
        if key in gone:
            raise StateError("already yanked")
        gone.add(key)

    def _apply_freeze(self, ev) -> None:
        self.deps[ev["deployment_id"]].freezes.append((ev["from"], ev["until"]))

    def _apply_advisory(self, ev) -> None:
        if ev["advisory_id"] in self.advs:
            raise StateError("duplicate advisory")
        adv = Adv(ev["advisory_id"], ev.get("ecosystem", "plain"), ev["package"], ev["ranges"],
                  ev["severity"], ev["likelihood"], ev["day"], self.seq)
        self.advs[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.pk, []).append(adv.advisory_id)
        for dep_id in self.running.get(adv.pk, ()):
            dep = self.deps[dep_id]
            version_text, vt = dep.pkgs[adv.pk]
            if inside(vt, adv.ranges_t):
                self._open_ep(dep, dep_id, adv, version_text, ev["day"], 2)

    def _exposed_pairs(self, adv, since):
        """(deployment id, exposure) of every exposure of the advisory that holds on, or
        was open on, some day from `since` on."""
        for dep_id in self.adv_deps.get(adv.advisory_id, ()):
            for ep in self.deps[dep_id].eps.get(adv.advisory_id, ()):
                if ep.closed_day is None or ep.closed_day >= since:
                    yield dep_id, ep

    def _apply_exploited(self, ev) -> None:
        adv = self.advs[ev["advisory_id"]]
        if adv.exploited_day is not None:
            raise StateError("already exploited")
        since = ev.get("since", ev["day"])
        pairs = list(self._exposed_pairs(adv, since))
        for dep_id, ep in pairs:
            self._contrib(dep_id, adv, ep, -1)
        adv.exploited_day = since
        for dep_id, ep in pairs:
            self._contrib(dep_id, adv, ep, 1)
        if since < ev["day"]:
            self.flags_back.append((self.hw, adv.advisory_id, since))
            self.flag_K.append(self.hw)

    def _revise(self, adv, day, ranges_t, severity) -> None:
        """An amendment or a withdrawal (ranges_t None) at the tail of the timeline."""
        open_now = [(dep_id, self.exp[(dep_id, adv.advisory_id)])
                    for dep_id in self.adv_exp.get(adv.advisory_id, ())]
        for dep_id, ep in open_now:
            self._contrib(dep_id, adv, ep, -1)
        adv.revise(day, self.seq, ranges_t, severity)
        adv.severity = severity
        touched = {dep_id for dep_id, _ in open_now}
        for dep_id in list(self.running.get(adv.pk, ())):
            if self._adv_moment(self.deps[dep_id], dep_id, adv, ranges_t, day, 1):
                touched.add(dep_id)
        for dep_id in touched:
            lst = self.deps[dep_id].eps.get(adv.advisory_id)
            if lst:
                self._contrib(dep_id, adv, lst[-1], 1)
        for dep_id in self.adv_exp.get(adv.advisory_id, ()):
            key = (dep_id, adv.advisory_id)
            self.fix_by[key] = self.exp[key].opened_day + fix_days(severity)

    def _apply_amendment(self, ev) -> None:
        adv = self.advs[ev["advisory_id"]]
        if adv.withdrawn_day is not None:
            raise StateError("amendment of a withdrawn advisory")
        if "ranges" in ev:
            adv.ranges = ev["ranges"]
            adv.ranges_t = adv.keys_of(adv.ecosystem, ev["ranges"])
        severity = ev.get("severity", adv.severity)
        adv.amended_day = ev["day"]
        self._revise(adv, ev["day"], adv.ranges_t, severity)

    def _apply_withdrawal(self, ev) -> None:
        adv = self.advs[ev["advisory_id"]]
        if adv.withdrawn_day is not None:
            raise StateError("already withdrawn")
        adv.withdrawn_day = ev["day"]
        self._revise(adv, ev["day"], None, adv.severity)

    def _apply_acceptance(self, ev) -> None:
        key = (ev["deployment_id"], ev["advisory_id"])
        ep = self.exp.get(key)
        if ep is None:
            raise StateError("acceptance of an exposure that does not hold")
        adv = self.advs[ev["advisory_id"]]
        self._contrib(key[0], adv, ep, -1)
        entry = self.acc.get(key)
        if entry is None:
            entry = self.acc[key] = [[], [], []]
        entry[0].append(ev["day"])
        entry[1].append(max(ev["until"], entry[1][-1]) if entry[1] else ev["until"])
        entry[2].append((ev["day"], ev["until"]))
        self._contrib(key[0], adv, ep, 1)

    def _apply_scan(self, ev, late) -> None:
        dep = self.deps[ev["deployment_id"]]
        new: dict[tuple, tuple] = {}
        for entry in ev["packages"]:
            # a stage-1 log holds [package, version] pairs: every package is plain
            pk, version_text = ((entry[0], entry[1]), entry[2]) if len(entry) == 3 else \
                (("plain", entry[0]), entry[1])
            vt = parse(pk[0], version_text)
            if vt not in self.rel_text.get(pk, ()) or pk in new:
                raise StateError("bad scan")
            new[pk] = (version_text, vt)
        day = ev["day"]
        old = dep.pkgs
        for package, value in new.items():             # share what a rescan left as it was
            if old.get(package) == value:
                new[package] = old[package]
        if late:
            self._late_scan(dep, new, day)
            return
        dep_id = dep.deployment_id
        for package in old:
            if package not in new:
                self.running[package].discard(dep_id)
        for package in new:
            self.running.setdefault(package, set()).add(dep_id)
        if new == old:
            new = old
        dep.last_scan_day = day
        dep.scans.append((day, self.seq, new))
        self._scan_moment(dep, dep_id, day, (day, self.seq), new, 2)

    def _apply_change(self, ev) -> None:
        dep = self.deps[ev["deployment_id"]]
        day = ev["day"]
        if "criticality" in ev:
            mine = [(self.advs[advisory_id], ep) for advisory_id, lst in dep.eps.items()
                    for ep in lst if ep.closed_day is None or ep.closed_day >= day]
            for adv, ep in mine:
                self._contrib(dep.deployment_id, adv, ep, -1)
            dep.criticality = ev["criticality"]
            self._remember(dep.crit_hist, day, dep.criticality)
            for adv, ep in mine:
                self._contrib(dep.deployment_id, adv, ep, 1)
        if "windows" in ev:
            dep.windows = list(ev["windows"])
            self._remember(dep.win_hist, day, tuple(dep.windows))

    @staticmethod
    def _remember(history, day, value) -> None:
        if history[-1][0] == day:
            history[-1] = (day, value)
        else:
            history.append((day, value))

    def _apply_token(self, ev) -> None:
        token = ev["token"]
        if token in self.held:
            raise StateError("token reused")
        if "role" in ev:
            if ev["role"] not in ("feed", "scanner"):
                raise StateError("bad role")
            self.tokens.pop(self.role_token[ev["role"]], None)
            self.role_token[ev["role"]] = token
            self.tokens[token] = (ev["role"],)
        else:
            team_id = ev["team_id"]
            if team_id not in self.team_token:
                raise StateError("unknown team")
            self.tokens.pop(self.team_token[team_id], None)
            self.team_token[team_id] = token
            self.tokens[token] = ("team", team_id)
        self.held.add(token)

    def _apply_plan(self, ev) -> None:
        if ev["day"] in self.plans:
            raise StateError("duplicate plan")
        # a stage-1 log holds (deployment, package, version): every package is plain
        self.plans[ev["day"]] = (ev["slots"], [
            tuple(u) if len(u) == 4 else (u[0], "plain", u[1], u[2]) for u in ev["upgrades"]])

    # ---- acceptances ------------------------------------------------------------------------

    def accepted_on(self, dep_id, advisory_id, day):
        """The highest `until` of the acceptances of the pair covering `day`, or None."""
        entry = self.acc.get((dep_id, advisory_id))
        return None if entry is None else accepted_until(entry, day)

    def accepted_pairs(self, day) -> set:
        """The open exposures accepted on `day`."""
        return {key for key, entry in self.acc.items()
                if key in self.exp and accepted_until(entry, day) is not None}

    # ---- views of the past -----------------------------------------------------------------

    def _view(self, as_of: int, known: int) -> View:
        """The state of day `as_of` as known at the end of day `known` (below the highest
        accepted day): the deployments with a late scan that came in after `known`, dated no
        later than `as_of`, are rebuilt without it, and the advisories flagged after `known`
        with a `since` no later than `as_of` are not exploited yet."""
        stamp = (as_of, known, len(self.late_scans), len(self.flags_back))
        found = self.views.get(stamp)
        if found is not None:
            return found
        marks: dict[str, set] = {}
        for _, seq, dep_id, day in self._late_after(as_of, known):
            marks.setdefault(dep_id, set()).add(seq)
        noflag = frozenset(
            advisory_id for _, advisory_id, since in
            self.flags_back[bisect.bisect_right(self.flag_K, known):] if since <= as_of)
        view = View(self, {dep_id: frozenset(seqs) for dep_id, seqs in marks.items()}, noflag)
        self.views[stamp] = view
        if len(self.views) > 300:
            self.views.popitem(last=False)
        return view

    def _late_window(self, as_of, known):
        """The indexes (lo, hi) of the late scans that came in after `known` and can bear on
        day `as_of`: none came in more than `max_lag` days after the day it carries."""
        return (bisect.bisect_right(self.late_K, known),
                bisect.bisect_right(self.late_K, as_of + self.max_lag))

    def _late_after(self, as_of, known):
        """The late scans that came in after `known`, dated no later than `as_of`."""
        lo, hi = self._late_window(as_of, known)
        return [late for late in self.late_scans[lo:hi] if late[3] <= as_of]

    def fork(self, dep_id, marks) -> Lane:
        """The deployment without the late scans `marks` (their `seq`s): what it held on every
        day, as known before they came in."""
        key = (dep_id, marks)
        lane = self.lanes.get(key)
        if lane is None:
            dep = self.deps[dep_id]
            first = min(scan[0] for scan in dep.scans if scan[1] in marks)
            lane = self._truncate(dep, first, True)           # what held before day `first`
            scans = [scan for scan in dep.scans if scan[1] not in marks]
            self._replay(lane, dep_id, scans, first, 0)
            self.lanes[key] = lane
            if len(self.lanes) > 400:
                self.lanes.popitem(last=False)
        return lane

    # ---- reads ---------------------------------------------------------------------------

    def exposure_row(self, dep_id, advisory_id, exposure, day, noflag=_NONE) -> dict:
        """The exposure as it stood at the end of `day`."""
        adv = self.advs[advisory_id]
        version, via_names = exposure.at(day)
        due = exposure.opened_day + fix_days(adv.severity_at(day))
        entry = self.acc.get((dep_id, advisory_id))
        until = None if entry is None else accepted_until(entry, day)
        exploited_day = adv.exploited_day
        return {
            "deployment_id": dep_id, "advisory_id": advisory_id,
            "ecosystem": exposure.ecosystem, "package": exposure.package,
            "version": version, "via": list(via_names),
            "opened_day": exposure.opened_day, "fix_by": due,
            "exploited": exploited_day is not None and exploited_day <= day
            and advisory_id not in noflag,
            "overdue": day > due and until is None, "accepted_until": until,
        }

    def summary_at(self, day: int, known=None) -> dict:
        """The summary of the fleet as it stood at the end of `day` (up to the highest
        accepted day), as known after `known`."""
        count, overdue, exploited, risk = self._total(day)
        if known is not None and known < self.hw:
            stamp = (day, known, len(self.late_scans), len(self.flags_back))
            cached = self.known_sums.get(stamp)
            if cached is None:
                cached = self.known_sums[stamp] = self._known_delta(day, known)
                if len(self.known_sums) > 2000:
                    self.known_sums.popitem(last=False)
            count += cached[0]
            overdue += cached[1]
            exploited += cached[2]
            risk += cached[3]
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def summary(self) -> dict:
        return self.summary_at(self.hw)

    def summary_slow(self) -> dict:
        """The summary of the highest accepted day recomputed from the open exposures
        (reference for tests)."""
        total = [0, 0, 0, 0]
        for (dep_id, advisory_id), ep in self.exp.items():
            adv = self.advs[advisory_id]
            vector = self._eval(self.deps[dep_id], adv, ep.opened_day,
                                self.acc.get((dep_id, advisory_id)), self.hw, adv.exploited_day)
            for i in range(4):
                total[i] += vector[i]
        return {"day": self.hw, "open_exposures": total[0], "overdue": total[1],
                "exploited_open": total[2], "risk": total[3]}

    def _known_delta(self, day, known) -> tuple:
        """What the summary of `day` differs by when only what was known after `known` counts:
        each late scan that came in later took the deployment's exposures from one set to
        another (`late_recs`); taking them back, with the exposures held back from the
        advisories whose exploit flag came in later, gives the difference."""
        change = [0, 0, 0, 0]
        advs, deps, acc = self.advs, self.deps, self.acc
        eval_ = self._eval

        def add(dep_id, advisory_id, opened, closed, sign, flagged=True):
            if opened > day or (closed is not None and closed <= day):
                return
            adv = advs[advisory_id]
            vector = eval_(deps[dep_id], adv, opened, acc.get((dep_id, advisory_id)), day,
                           adv.exploited_day if flagged else None)
            for i in range(4):
                change[i] += sign * vector[i]
        lo, hi = self._late_window(day, known)
        taken = [(self.late_recs[i], self.late_scans[i][3]) for i in range(lo, hi)]
        taken = [recs for recs, dated in taken if dated <= day]
        for removed, added in taken:
            for rec in added:
                add(*rec, -1)
            for rec in removed:
                add(*rec, 1)
        flagged = {advisory_id for _, advisory_id, since in
                   self.flags_back[bisect.bisect_right(self.flag_K, known):] if since <= day}
        for advisory_id in flagged:
            # what the exposures to it were, as known: today's, less what the late scans
            # added, plus what they removed; none of them exploited yet
            for dep_id in self.adv_deps.get(advisory_id, ()):
                for ep in deps[dep_id].eps.get(advisory_id, ()):
                    if ep.shown_on(day):
                        add(dep_id, advisory_id, ep.opened_day, ep.closed_day, -1)
                        add(dep_id, advisory_id, ep.opened_day, ep.closed_day, 1, False)
            for removed, added in taken:
                for rec in added:
                    if rec[1] == advisory_id:
                        add(*rec, 1)
                        add(*rec, -1, False)
                for rec in removed:
                    if rec[1] == advisory_id:
                        add(*rec, -1)
                        add(*rec, 1, False)
        return tuple(change)

    def exposure_page(self, team_id, deployment_id, after, limit, ecosystem=None, as_of=None,
                      known=None):
        """(rows, has_more): exposures visible to `team_id` (None: all) that hold at the end
        of day `as_of` (default: the highest accepted day), as known after `known`, optionally
        of one deployment and of one ecosystem, strictly after the cursor pair `after`, at
        most `limit` of them."""
        hw = self.hw
        day = hw if as_of is None else as_of
        view = self._view(day, known) if known is not None and known < hw else None
        noflag = view.noflag if view is not None else _NONE
        if deployment_id is not None:
            order = [deployment_id]
        elif team_id is not None:
            order = self.team_deps.get(team_id, [])
        else:
            order = self.dep_order
        start = bisect.bisect_left(order, after[0]) if after is not None else 0
        mine = None                # with an ecosystem: deployment -> advisories of it, ever
        if ecosystem is not None:
            mine = self.ever.get(ecosystem)
            if not mine:
                return [], False
        current = day >= hw
        rows = []
        for i in range(start, len(order)):
            dep_id = order[i]
            lane = view.lane(dep_id) if view is not None else None
            if lane is None:
                lane = self.deps[dep_id]
                if mine is not None:
                    candidates = mine.get(dep_id)
                    if not candidates:
                        continue
                else:
                    candidates = None
                if current:
                    held = lane.open
                    if not held:
                        continue
                    pairs = held if candidates is None else \
                        {a: held[a] for a in candidates if a in held}
                else:
                    pairs = self._shown(lane, candidates, day)
            else:
                pairs = self._shown(lane, None, day)
            if not pairs:
                continue
            advisory_ids = sorted(pairs)
            if after is not None and dep_id == after[0]:
                advisory_ids = advisory_ids[bisect.bisect_right(advisory_ids, after[1]):]
            for advisory_id in advisory_ids:
                ep = pairs[advisory_id]
                if ecosystem is not None and ep.ecosystem != ecosystem:
                    continue
                if len(rows) == limit:
                    return rows, True
                rows.append(self.exposure_row(dep_id, advisory_id, ep, day, noflag))
        return rows, False

    @staticmethod
    def _shown(lane, candidates, day) -> dict:
        """advisory -> the exposure of the lane that holds at the end of `day`."""
        found = {}
        for advisory_id in (lane.eps if candidates is None else candidates):
            lst = lane.eps.get(advisory_id)
            if lst:
                for ep in reversed(lst):
                    if ep.shown_on(day):
                        found[advisory_id] = ep
                        break
        return found

    def export_exposures(self, with_ecosystem: bool = True, with_via: bool = True,
                         with_accepted: bool = True) -> list:
        """The open exposures as an export lists them; the older formats lack some fields."""
        rows = []
        for dep_id in self.dep_order:
            held = self.deps[dep_id].open
            for advisory_id in sorted(held):
                row = self.exposure_row(dep_id, advisory_id, held[advisory_id], self.hw)
                if not with_ecosystem:               # the shape a stage-1 export recorded
                    del row["ecosystem"]
                if not with_via:                     # stage 2 recorded no `via`
                    del row["via"]
                if not with_accepted:                # stage 3 recorded no acceptances
                    del row["accepted_until"]
                rows.append(row)
        return rows
