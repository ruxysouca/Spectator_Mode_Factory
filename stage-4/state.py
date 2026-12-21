"""The in-memory world of the service and the one function that changes it.

Every accepted request becomes an *event* (a plain JSON object). `State.apply` is the only
code that mutates the state, and it is used both for live requests and for rebuilding the
state from the durable log, so a restarted or imported service is the same service.
"""
from __future__ import annotations

import bisect

from deps import via
from vers import fix_days, inside, parse

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


class StateError(Exception):
    """An event does not fit the state (only possible for a corrupt log or import)."""


class Dep:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "pkgs", "last_scan_day",
                 "freezes", "via", "scans", "crit_hist", "win_hist")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.pkgs: dict[tuple, tuple] = {}        # (ecosystem, package) -> (text, version key)
        self.last_scan_day = None
        self.freezes: list[tuple] = []            # [(from, until)]
        self.via: dict[tuple, tuple] = {}         # package -> names of the top-level packages
        # What the deployment looked like, for reads of the past: each list holds
        # (day, value) in day order, the value being the one in force from the end of that day.
        self.scans: list[tuple] = []              # (day, pkgs) of each scan
        self.crit_hist: list[tuple] = [(0, criticality)]
        self.win_hist: list[tuple] = [(0, tuple(windows))]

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
        return history[bisect.bisect_right(history, day, key=lambda item: item[0]) - 1][1]

    def record_at(self, day: int) -> dict:
        """The deployment as it stood at the end of `day`."""
        i = bisect.bisect_right(self.scans, day, key=lambda item: item[0]) - 1
        scan_day, pkgs = self.scans[i] if i >= 0 else (None, {})
        return {
            "deployment_id": self.deployment_id, "team_id": self.team_id,
            "criticality": self._at(self.crit_hist, day),
            "windows": list(self._at(self.win_hist, day)),
            "packages": [{"ecosystem": p[0], "package": p[1], "version": pkgs[p][0]}
                         for p in sorted(pkgs)],
            "last_scan_day": scan_day,
        }


class Adv:
    __slots__ = ("advisory_id", "ecosystem", "package", "pk", "ranges", "ranges_t", "severity",
                 "likelihood", "published_day", "exploited_day")

    def __init__(self, advisory_id, ecosystem, package, ranges, severity, likelihood,
                 published_day):
        self.advisory_id = advisory_id
        self.ecosystem = ecosystem
        self.package = package
        self.pk = (ecosystem, package)
        self.ranges = ranges                       # as given: [{"introduced", "fixed"}]
        self.ranges_t = tuple(
            (None if r["introduced"] is None else parse(ecosystem, r["introduced"]),
             None if r["fixed"] is None else parse(ecosystem, r["fixed"])) for r in ranges)
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None

    def record(self) -> dict:
        return {
            "advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in self.ranges],
            "severity": self.severity, "likelihood": self.likelihood,
            "published_day": self.published_day, "exploited_day": self.exploited_day,
        }


class Exposure:
    __slots__ = ("ecosystem", "package", "version", "via", "opened_day", "fix_by", "late",
                 "closed_day", "hist")

    def __init__(self, ecosystem, package, version, via, opened_day, fix_by, late):
        self.ecosystem, self.package, self.version = ecosystem, package, version
        self.via = via                             # names of the top-level packages
        self.opened_day, self.fix_by = opened_day, fix_by
        self.late = late                           # highest accepted day > fix_by
        self.closed_day = None                     # the day it stopped holding
        self.hist = None      # None until version or via change: [(day, version, via)]

    def at(self, day: int):
        """(version, via) at the end of `day`, which is inside the exposure's life."""
        hist = self.hist
        if hist is None:
            return self.version, self.via
        entry = hist[bisect.bisect_right(hist, day, key=lambda item: item[0]) - 1]
        return entry[1], entry[2]


class State:
    def __init__(self, reset: dict):
        self.reset_body = reset
        self.hw = 0                                   # highest accepted day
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
        self.exp: dict[tuple, Exposure] = {}
        self.fix_by: dict[tuple, int] = {}            # (deployment, advisory) -> fix-by day
        self.dep_exp: dict[str, dict] = {}            # deployment -> {advisory -> Exposure}
        self.adv_exp: dict[str, set] = {}             # advisory -> deployments exposed to it
        self.dep_order = sorted(self.deps)            # deployment ids in spec §9 order
        self.team_deps: dict[str, list] = {}
        for dep_id in self.dep_order:
            self.team_deps.setdefault(self.deps[dep_id].team_id, []).append(dep_id)
        # Incrementally kept summary aggregates (spec §11). Per deployment: the sum of
        # severity x exploited-factor over its open exposures that are not overdue / overdue.
        self.dep_units = {dep_id: [0, 0] for dep_id in self.deps}
        self.n_overdue = 0
        self.n_exploited = 0
        self.by_fix: dict[int, set] = {}              # fix_by -> keys of exposures with it
        self.fix_sorted: list[int] = []               # distinct fix_by values, ascending
        self.plans: dict[int, tuple] = {}   # day -> (slots, [(dep, ecosystem, pkg, version)])
        # Reading the past: exposures that closed, by deployment and advisory (a closed
        # exposure may open again as a new one), and the summary at the end of each day the
        # service moved past (see `_advance`).
        self.past: dict[str, dict] = {}
        self.ever: dict[str, dict] = {}               # ecosystem -> deployment -> advisories it was ever exposed to
        self.snap_days: list[int] = []
        self.snaps: list[tuple] = []
        self.floor = 0                                # earliest day `as_of` may name

    # ---- tokens --------------------------------------------------------------------------

    def _index_tokens(self) -> None:
        self.tokens = {tok: ("team", tid) for tid, tok in self.team_token.items()}
        for role, tok in self.role_token.items():
            self.tokens[tok] = (role,)

    # ---- exposures -----------------------------------------------------------------------

    @staticmethod
    def _unit(adv) -> int:
        """severity x (10 once exploited): an exposure's weight is criticality x unit
        (x5 when overdue)."""
        return adv.severity * (EXPLOITED_FACTOR if adv.exploited_day is not None else 1)

    def _open(self, dep_id, adv, version_text, day) -> None:
        fix_by = day + fix_days(adv.severity)
        late = self.hw > fix_by
        exposure = Exposure(adv.ecosystem, adv.package, version_text,
                            self.deps[dep_id].via.get(adv.pk, ()), day, fix_by, late)
        key = (dep_id, adv.advisory_id)
        self.exp[key] = exposure
        self.fix_by[key] = fix_by
        self.dep_exp.setdefault(dep_id, {})[adv.advisory_id] = exposure
        self.adv_exp.setdefault(adv.advisory_id, set()).add(dep_id)
        self.ever.setdefault(adv.ecosystem, {}).setdefault(dep_id, set()).add(adv.advisory_id)
        self.dep_units[dep_id][1 if late else 0] += self._unit(adv)
        if late:
            self.n_overdue += 1
        if adv.exploited_day is not None:
            self.n_exploited += 1
        bucket = self.by_fix.get(fix_by)
        if bucket is None:
            bucket = self.by_fix[fix_by] = set()
            bisect.insort(self.fix_sorted, fix_by)
        bucket.add(key)

    def _close(self, dep_id, advisory_id, day) -> None:
        key = (dep_id, advisory_id)
        exposure = self.exp.pop(key)
        exposure.closed_day = day
        self.past.setdefault(dep_id, {}).setdefault(advisory_id, []).append(exposure)
        del self.fix_by[key]
        adv = self.advs[advisory_id]
        held = self.dep_exp[dep_id]
        del held[advisory_id]
        if not held:
            del self.dep_exp[dep_id]
        self.adv_exp[advisory_id].discard(dep_id)
        self.dep_units[dep_id][1 if exposure.late else 0] -= self._unit(adv)
        if exposure.late:
            self.n_overdue -= 1
        if adv.exploited_day is not None:
            self.n_exploited -= 1
        self.by_fix[exposure.fix_by].discard(key)

    def _advance(self, day: int) -> None:
        """Raise the highest accepted day: exposures whose fix-by day it passes turn overdue.
        What the fleet looked like when the old day ended is kept for reads of the past: the
        summary then, and for each fix-by day the move passes, the running totals of the
        overdue exposures and of the risk they add (their weight rises by four times)."""
        old = self.hw
        low = bisect.bisect_left(self.fix_sorted, old)
        high = bisect.bisect_left(self.fix_sorted, day)
        base = self.summary()
        flips, count, extra = [], 0, 0
        for fix_by in self.fix_sorted[low:high]:
            for key in self.by_fix[fix_by]:
                exposure = self.exp[key]
                unit = self._unit(self.advs[key[1]])
                units = self.dep_units[key[0]]
                units[0] -= unit
                units[1] += unit
                exposure.late = True
                self.n_overdue += 1
                count += 1
                extra += self.deps[key[0]].criticality * unit * (OVERDUE_FACTOR - 1)
            flips.append((fix_by, count, extra))
        self.snap_days.append(old)
        self.snaps.append((day, base, [f[0] for f in flips], flips))
        self.hw = day

    # ---- the one mutation ----------------------------------------------------------------

    def apply(self, event: dict) -> None:
        day = event["day"]
        if day > self.hw:
            self._advance(day)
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
                  ev["severity"], ev["likelihood"], ev["day"])
        self.advs[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.pk, []).append(adv.advisory_id)
        for dep_id in self.running.get(adv.pk, ()):
            version_text, vt = self.deps[dep_id].pkgs[adv.pk]
            if inside(vt, adv.ranges_t):
                self._open(dep_id, adv, version_text, ev["day"])

    def _apply_exploited(self, ev) -> None:
        adv = self.advs[ev["advisory_id"]]
        if adv.exploited_day is not None:
            raise StateError("already exploited")
        adv.exploited_day = ev["day"]
        exposed = self.adv_exp.get(adv.advisory_id, ())
        self.n_exploited += len(exposed)
        extra = adv.severity * (EXPLOITED_FACTOR - 1)
        for dep_id in exposed:
            self.dep_units[dep_id][1 if self.exp[(dep_id, adv.advisory_id)].late else 0] += extra

    def _apply_scan(self, ev) -> None:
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
        for package in old:
            if package not in new:
                self.running[package].discard(dep.deployment_id)
        for package in new:
            self.running.setdefault(package, set()).add(dep.deployment_id)
        for package, value in new.items():             # share what a rescan left as it was
            if old.get(package) == value:
                new[package] = old[package]
        if new == old:
            new = old
        dep.pkgs = new
        dep.last_scan_day = day
        if dep.scans and dep.scans[-1][0] == day:
            dep.scans[-1] = (day, new)
        else:
            dep.scans.append((day, new))
        dep.via = via({pk: value[1] for pk, value in new.items()}, self.req)
        held = self.dep_exp.get(dep.deployment_id)
        if held:
            for advisory_id in list(held):
                exposure = held[advisory_id]
                adv = self.advs[advisory_id]
                now = new.get(adv.pk)
                if now is not None and inside(now[1], adv.ranges_t):
                    self._set(exposure, day, now[0], dep.via[adv.pk])
                else:
                    self._close(dep.deployment_id, advisory_id, day)
        for pk, (version_text, vt) in new.items():
            for advisory_id in self.adv_by_pkg.get(pk, ()):
                if (dep.deployment_id, advisory_id) in self.exp:
                    continue
                adv = self.advs[advisory_id]
                if inside(vt, adv.ranges_t):
                    self._open(dep.deployment_id, adv, version_text, day)

    @staticmethod
    def _set(exposure, day, version, via) -> None:
        """The exposure now shows `version` and `via`; remember what it showed before."""
        if exposure.version == version and exposure.via == via:
            return
        hist = exposure.hist
        if hist is None:
            hist = exposure.hist = [(exposure.opened_day, exposure.version, exposure.via)]
        if hist[-1][0] == day:
            hist[-1] = (day, version, via)
        else:
            hist.append((day, version, via))
        exposure.version, exposure.via = version, via

    def _apply_change(self, ev) -> None:
        dep = self.deps[ev["deployment_id"]]
        day = ev["day"]
        if "criticality" in ev:
            dep.criticality = ev["criticality"]
            self._remember(dep.crit_hist, day, dep.criticality)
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

    # ---- views ---------------------------------------------------------------------------

    def exposure_row(self, key, exposure: Exposure) -> dict:
        adv = self.advs[key[1]]
        return {
            "deployment_id": key[0], "advisory_id": key[1], "ecosystem": exposure.ecosystem,
            "package": exposure.package, "version": exposure.version, "via": list(exposure.via),
            "opened_day": exposure.opened_day, "fix_by": exposure.fix_by,
            "exploited": adv.exploited_day is not None, "overdue": exposure.late,
        }

    def exposure_row_at(self, key, exposure: Exposure, day: int) -> dict:
        """The exposure as it stood at the end of `day`."""
        version, via = exposure.at(day)
        exploited_day = self.advs[key[1]].exploited_day
        return {
            "deployment_id": key[0], "advisory_id": key[1], "ecosystem": exposure.ecosystem,
            "package": exposure.package, "version": version, "via": list(via),
            "opened_day": exposure.opened_day, "fix_by": exposure.fix_by,
            "exploited": exploited_day is not None and exploited_day <= day,
            "overdue": day > exposure.fix_by,
        }

    def summary_at(self, day: int) -> dict:
        """The summary of the fleet as it stood at the end of `day`, 0 up to the highest
        accepted day: the live one for that day, a kept one for any earlier day."""
        if day >= self.hw:
            return self.summary()
        i = bisect.bisect_right(self.snap_days, day) - 1
        _, base, fixes, flips = self.snaps[i]
        j = bisect.bisect_left(fixes, day)
        count, extra = (flips[j - 1][1], flips[j - 1][2]) if j else (0, 0)
        return {"day": day, "open_exposures": base["open_exposures"],
                "overdue": base["overdue"] + count, "exploited_open": base["exploited_open"],
                "risk": base["risk"] + extra}

    def weight(self, key, exposure: Exposure, day: int) -> int:
        adv = self.advs[key[1]]
        value = self.deps[key[0]].criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            value *= EXPLOITED_FACTOR
        if day > exposure.fix_by:
            value *= OVERDUE_FACTOR
        return value

    def summary(self) -> dict:
        """The fleet as of the highest accepted day, from the incremental aggregates."""
        risk = 0
        for dep_id, (fresh, late) in self.dep_units.items():
            risk += self.deps[dep_id].criticality * (fresh + OVERDUE_FACTOR * late)
        return {"day": self.hw, "open_exposures": len(self.exp), "overdue": self.n_overdue,
                "exploited_open": self.n_exploited, "risk": risk}

    def summary_slow(self) -> dict:
        """The same summary recomputed from scratch (reference for tests)."""
        overdue = exploited = risk = 0
        for key, exposure in self.exp.items():
            if self.hw > exposure.fix_by:
                overdue += 1
            if self.advs[key[1]].exploited_day is not None:
                exploited += 1
            risk += self.weight(key, exposure, self.hw)
        return {"day": self.hw, "open_exposures": len(self.exp), "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def _open_at(self, dep_id, advisory_id, day):
        """The exposure of the deployment to the advisory that was open at the end of `day`."""
        current = self.dep_exp.get(dep_id, {}).get(advisory_id)
        if current is not None and current.opened_day <= day:
            return current
        for exposure in self.past.get(dep_id, {}).get(advisory_id, ()):
            if exposure.opened_day <= day < exposure.closed_day:
                return exposure
        return None

    def exposure_page(self, team_id, deployment_id, after, limit, ecosystem=None, as_of=None):
        """(rows, has_more): open exposures visible to `team_id` (None: all), optionally of one
        deployment and of one ecosystem, strictly after the cursor pair `after`, at most
        `limit` of them."""
        if deployment_id is not None:
            order = [deployment_id]
        elif team_id is not None:
            order = self.team_deps.get(team_id, [])
        else:
            order = self.dep_order
        start = bisect.bisect_left(order, after[0]) if after is not None else 0
        past = as_of is not None and as_of < self.hw
        mine = None                # with an ecosystem: deployment -> advisories of it, ever
        if ecosystem is not None:
            mine = self.ever.get(ecosystem)
            if not mine:
                return [], False
        rows = []
        for i in range(start, len(order)):
            dep_id = order[i]
            held = self.dep_exp.get(dep_id)
            if mine is not None:
                ever = mine.get(dep_id)
                if not ever:
                    continue
                if past:
                    ids = ever
                else:
                    ids = [a for a in ever if held and a in held]
            elif past:
                ids = {*(held or ()), *self.past.get(dep_id, ())}
            else:
                ids = None
            if past:
                found = {}
                for advisory_id in ids:
                    exposure = self._open_at(dep_id, advisory_id, as_of)
                    if exposure is not None:
                        found[advisory_id] = exposure
                held = found
            elif ids is not None:
                held = {a: held[a] for a in ids}
            if not held:
                continue
            advisory_ids = sorted(held)
            if after is not None and dep_id == after[0]:
                advisory_ids = advisory_ids[bisect.bisect_right(advisory_ids, after[1]):]
            for advisory_id in advisory_ids:
                if ecosystem is not None and held[advisory_id].ecosystem != ecosystem:
                    continue
                if len(rows) == limit:
                    return rows, True
                rows.append(self.exposure_row_at((dep_id, advisory_id), held[advisory_id], as_of)
                            if past else self.exposure_row((dep_id, advisory_id), held[advisory_id]))
        return rows, False

    def export_exposures(self, with_ecosystem: bool = True, with_via: bool = True) -> list:
        """The open exposures as an export lists them; the older formats lack some fields."""
        rows = []
        for dep_id in self.dep_order:
            held = self.dep_exp.get(dep_id)
            for advisory_id in sorted(held or ()):
                row = self.exposure_row((dep_id, advisory_id), held[advisory_id])
                if not with_ecosystem:               # the shape a stage-1 export recorded
                    del row["ecosystem"]
                if not with_via:                     # stage 2 recorded no `via`
                    del row["via"]
                rows.append(row)
        return rows
