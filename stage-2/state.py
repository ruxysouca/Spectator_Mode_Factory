"""The in-memory world of the service and the one function that changes it.

Every accepted request becomes an *event* (a plain JSON object). `State.apply` is the only
code that mutates the state, and it is used both for live requests and for rebuilding the
state from the durable log, so a restarted or imported service is the same service.
"""
from __future__ import annotations

import bisect

from vers import fix_days, inside, parse

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


class StateError(Exception):
    """An event does not fit the state (only possible for a corrupt log or import)."""


class Dep:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "pkgs", "last_scan_day",
                 "freezes")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.pkgs: dict[tuple, tuple] = {}        # (ecosystem, package) -> (text, version key)
        self.last_scan_day = None
        self.freezes: list[tuple] = []            # [(from, until)]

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
    __slots__ = ("ecosystem", "package", "version", "opened_day", "fix_by", "late")

    def __init__(self, ecosystem, package, version, opened_day, fix_by, late):
        self.ecosystem, self.package, self.version = ecosystem, package, version
        self.opened_day, self.fix_by = opened_day, fix_by
        self.late = late                           # highest accepted day > fix_by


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
        exposure = Exposure(adv.ecosystem, adv.package, version_text, day, fix_by, late)
        key = (dep_id, adv.advisory_id)
        self.exp[key] = exposure
        self.fix_by[key] = fix_by
        self.dep_exp.setdefault(dep_id, {})[adv.advisory_id] = exposure
        self.adv_exp.setdefault(adv.advisory_id, set()).add(dep_id)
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

    def _close(self, dep_id, advisory_id) -> None:
        key = (dep_id, advisory_id)
        exposure = self.exp.pop(key)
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
        """Raise the highest accepted day: exposures whose fix-by day it passes turn overdue."""
        low = bisect.bisect_left(self.fix_sorted, self.hw)
        high = bisect.bisect_left(self.fix_sorted, day)
        for fix_by in self.fix_sorted[low:high]:
            for key in self.by_fix[fix_by]:
                exposure = self.exp[key]
                unit = self._unit(self.advs[key[1]])
                units = self.dep_units[key[0]]
                units[0] -= unit
                units[1] += unit
                exposure.late = True
                self.n_overdue += 1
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
        for package in dep.pkgs:
            if package not in new:
                self.running[package].discard(dep.deployment_id)
        for package in new:
            self.running.setdefault(package, set()).add(dep.deployment_id)
        dep.pkgs = new
        dep.last_scan_day = ev["day"]
        held = self.dep_exp.get(dep.deployment_id)
        if held:
            for advisory_id in list(held):
                exposure = held[advisory_id]
                adv = self.advs[advisory_id]
                now = new.get(adv.pk)
                if now is not None and inside(now[1], adv.ranges_t):
                    exposure.version = now[0]
                else:
                    self._close(dep.deployment_id, advisory_id)
        for pk, (version_text, vt) in new.items():
            for advisory_id in self.adv_by_pkg.get(pk, ()):
                if (dep.deployment_id, advisory_id) in self.exp:
                    continue
                adv = self.advs[advisory_id]
                if inside(vt, adv.ranges_t):
                    self._open(dep.deployment_id, adv, version_text, ev["day"])

    def _apply_change(self, ev) -> None:
        dep = self.deps[ev["deployment_id"]]
        if "criticality" in ev:
            dep.criticality = ev["criticality"]
        if "windows" in ev:
            dep.windows = list(ev["windows"])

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
            "package": exposure.package, "version": exposure.version, "opened_day": exposure.opened_day,
            "fix_by": exposure.fix_by, "exploited": adv.exploited_day is not None,
            "overdue": exposure.late,
        }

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

    def exposure_page(self, team_id, deployment_id, after, limit, ecosystem=None):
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
        rows = []
        for i in range(start, len(order)):
            dep_id = order[i]
            held = self.dep_exp.get(dep_id)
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
                rows.append(self.exposure_row((dep_id, advisory_id), held[advisory_id]))
        return rows, False

    def export_exposures(self, with_ecosystem: bool = True) -> list:
        rows = []
        for dep_id in self.dep_order:
            held = self.dep_exp.get(dep_id)
            for advisory_id in sorted(held or ()):
                row = self.exposure_row((dep_id, advisory_id), held[advisory_id])
                if not with_ecosystem:               # the shape a stage-1 export recorded
                    del row["ecosystem"]
                rows.append(row)
        return rows
