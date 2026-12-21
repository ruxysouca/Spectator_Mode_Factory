"""The in-memory world of the service and the one function that changes it.

Every accepted request becomes an *event* (a plain JSON object). `State.apply` is the only
code that mutates the state, and it is used both for live requests and for rebuilding the
state from the durable log, so a restarted or imported service is the same service.
"""
from __future__ import annotations

import bisect

from vers import fix_days, inside, parse_version, render

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


class StateError(Exception):
    """An event does not fit the state (only possible for a corrupt log or import)."""


class Dep:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "pkgs", "last_scan_day")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.pkgs: dict[str, tuple] = {}          # package -> (version text, version tuple)
        self.last_scan_day = None

    def record(self) -> dict:
        return {
            "deployment_id": self.deployment_id, "team_id": self.team_id,
            "criticality": self.criticality, "windows": list(self.windows),
            "packages": [{"package": p, "version": self.pkgs[p][0]} for p in sorted(self.pkgs)],
            "last_scan_day": self.last_scan_day,
        }


class Adv:
    __slots__ = ("advisory_id", "package", "ranges", "ranges_t", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, advisory_id, package, ranges, severity, likelihood, published_day):
        self.advisory_id = advisory_id
        self.package = package
        self.ranges = ranges                       # as given: [{"introduced", "fixed"}]
        self.ranges_t = tuple(
            (None if r["introduced"] is None else parse_version(r["introduced"]),
             None if r["fixed"] is None else parse_version(r["fixed"])) for r in ranges)
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None

    def record(self) -> dict:
        return {
            "advisory_id": self.advisory_id, "package": self.package,
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in self.ranges],
            "severity": self.severity, "likelihood": self.likelihood,
            "published_day": self.published_day, "exploited_day": self.exploited_day,
        }


class Exposure:
    __slots__ = ("package", "version", "opened_day", "fix_by")

    def __init__(self, package, version, opened_day, fix_by):
        self.package, self.version = package, version
        self.opened_day, self.fix_by = opened_day, fix_by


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
        self.rel_set: dict[str, set] = {}
        self.rel_sorted: dict[str, list] = {}
        self.advs: dict[str, Adv] = {}
        self.adv_by_pkg: dict[str, list] = {}
        self.running: dict[str, set] = {}             # package -> deployment ids running it
        self.exp: dict[tuple, Exposure] = {}
        self.exp_keys: list[tuple] = []               # sorted (deployment_id, advisory_id)
        self.dep_exp: dict[str, dict] = {}            # deployment -> {advisory -> Exposure}
        self.plans: dict[int, tuple] = {}             # day -> (slots, [(dep, pkg, version)])

    # ---- tokens --------------------------------------------------------------------------

    def _index_tokens(self) -> None:
        self.tokens = {tok: ("team", tid) for tid, tok in self.team_token.items()}
        for role, tok in self.role_token.items():
            self.tokens[tok] = (role,)

    # ---- exposures -----------------------------------------------------------------------

    def _open(self, dep_id, adv, package, version_text, day) -> None:
        exposure = Exposure(package, version_text, day, day + fix_days(adv.severity))
        key = (dep_id, adv.advisory_id)
        self.exp[key] = exposure
        bisect.insort(self.exp_keys, key)
        self.dep_exp.setdefault(dep_id, {})[adv.advisory_id] = exposure

    def _close(self, dep_id, advisory_id) -> None:
        key = (dep_id, advisory_id)
        del self.exp[key]
        pos = bisect.bisect_left(self.exp_keys, key)
        del self.exp_keys[pos]
        held = self.dep_exp[dep_id]
        del held[advisory_id]
        if not held:
            del self.dep_exp[dep_id]

    # ---- the one mutation ----------------------------------------------------------------

    def apply(self, event: dict) -> None:
        kind = event["t"]
        getattr(self, "_apply_" + kind)(event)
        day = event["day"]
        if day > self.hw:
            self.hw = day

    def _apply_release(self, ev) -> None:
        package, vt = ev["package"], parse_version(ev["version"])
        if vt is None:
            raise StateError("bad version")
        released = self.rel_set.setdefault(package, set())
        if vt in released:
            raise StateError("duplicate release")
        released.add(vt)
        bisect.insort(self.rel_sorted.setdefault(package, []), vt)

    def _apply_advisory(self, ev) -> None:
        if ev["advisory_id"] in self.advs:
            raise StateError("duplicate advisory")
        adv = Adv(ev["advisory_id"], ev["package"], ev["ranges"], ev["severity"],
                  ev["likelihood"], ev["day"])
        self.advs[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.package, []).append(adv.advisory_id)
        for dep_id in self.running.get(adv.package, ()):
            version_text, vt = self.deps[dep_id].pkgs[adv.package]
            if inside(vt, adv.ranges_t):
                self._open(dep_id, adv, adv.package, version_text, ev["day"])

    def _apply_exploited(self, ev) -> None:
        adv = self.advs[ev["advisory_id"]]
        if adv.exploited_day is not None:
            raise StateError("already exploited")
        adv.exploited_day = ev["day"]

    def _apply_scan(self, ev) -> None:
        dep = self.deps[ev["deployment_id"]]
        new: dict[str, tuple] = {}
        for package, version_text in ev["packages"]:
            vt = parse_version(version_text)
            if vt is None or vt not in self.rel_set.get(package, ()) or package in new:
                raise StateError("bad scan")
            new[package] = (version_text, vt)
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
                now = new.get(exposure.package)
                if now is not None and inside(now[1], adv.ranges_t):
                    exposure.version = now[0]
                else:
                    self._close(dep.deployment_id, advisory_id)
        for package, (version_text, vt) in new.items():
            for advisory_id in self.adv_by_pkg.get(package, ()):
                if (dep.deployment_id, advisory_id) in self.exp:
                    continue
                adv = self.advs[advisory_id]
                if inside(vt, adv.ranges_t):
                    self._open(dep.deployment_id, adv, package, version_text, ev["day"])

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
        self.plans[ev["day"]] = (ev["slots"], [tuple(u) for u in ev["upgrades"]])

    # ---- views ---------------------------------------------------------------------------

    def exposure_row(self, key, exposure: Exposure) -> dict:
        adv = self.advs[key[1]]
        return {
            "deployment_id": key[0], "advisory_id": key[1], "package": exposure.package,
            "version": exposure.version, "opened_day": exposure.opened_day,
            "fix_by": exposure.fix_by, "exploited": adv.exploited_day is not None,
            "overdue": self.hw > exposure.fix_by,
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
        overdue = exploited = risk = 0
        for key, exposure in self.exp.items():
            if self.hw > exposure.fix_by:
                overdue += 1
            if self.advs[key[1]].exploited_day is not None:
                exploited += 1
            risk += self.weight(key, exposure, self.hw)
        return {"day": self.hw, "open_exposures": len(self.exp), "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def exposure_page(self, team_id, deployment_id, after, limit):
        """(rows, has_more): open exposures visible to `team_id` (None: all), optionally of one
        deployment, strictly after the cursor pair `after`, at most `limit` of them."""
        keys = self.exp_keys
        start = 0
        if deployment_id is not None:
            start = bisect.bisect_left(keys, (deployment_id,))
        if after is not None:
            start = max(start, bisect.bisect_right(keys, after))
        rows = []
        for i in range(start, len(keys)):
            key = keys[i]
            if deployment_id is not None and key[0] != deployment_id:
                break
            if team_id is not None and self.deps[key[0]].team_id != team_id:
                continue
            if len(rows) == limit:
                return rows, True
            rows.append(self.exposure_row(key, self.exp[key]))
        return rows, False

    def export_exposures(self) -> list:
        return [self.exposure_row(k, self.exp[k]) for k in self.exp_keys]

    # ---- inputs of the planner -----------------------------------------------------------

    def release_text(self, vt) -> str:
        return render(vt)
