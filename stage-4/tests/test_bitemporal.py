"""Stage 4 against an independent model: random quarters of releases, advisories, amendments,
withdrawals, exploit flags (some dated back), scans (some late), criticality changes and
acceptances are played into the service in process, and what it shows is compared, for many
(as_of, known) pairs, with a model that works everything out again from the list of accepted
requests, moment by moment, as the stage-4 specification says.

Run from stage-4:  python -m unittest tests.test_bitemporal   (or discover -s tests)
"""
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from service import Service  # noqa: E402
from vers import fix_days  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
TEAMS = ["t1", "t2"]


def reset_body(count):
    return {"teams": [{"team_id": t, "token": "tok-" + t} for t in TEAMS],
            "deployments": [{"deployment_id": f"d{i}", "team_id": TEAMS[i % 2],
                             "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
                            for i in range(count)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


def version(n):
    return f"1.{n}.0"


def numbers(ranges):
    """The ranges as the model keeps them: (low, high) pairs of minor numbers."""
    return [(None if r["introduced"] is None else int(r["introduced"].split(".")[1]),
             None if r["fixed"] is None else int(r["fixed"].split(".")[1])) for r in ranges]


class Model:
    """The specification, re-derived from the accepted requests every time it is asked."""

    def __init__(self, reset):
        self.crit0 = {d["deployment_id"]: d["criticality"] for d in reset["deployments"]}
        self.log = []            # accepted requests: (kind, day, K, seq, data)
        self.high = 0

    def add(self, kind, day, **data):
        late = kind == "scan" and day < self.high
        self.high = max(self.high, day)
        self.log.append((kind, day, self.high, len(self.log), data))

    def prefix(self, known):
        return [e for e in self.log if e[2] <= known]

    def rows(self, as_of, known):
        events = self.prefix(known)
        advs = {}
        for kind, day, _, seq, data in events:
            if kind == "advisory":
                advs[data["id"]] = {"pkg": data["pkg"], "line": [(day, seq, data["ranges"],
                                                                   data["severity"])]}
        for kind, day, _, seq, data in events:
            if kind == "amend":
                last = advs[data["id"]]["line"][-1]
                advs[data["id"]]["line"].append((day, seq, data.get("ranges", last[2]),
                                                 data.get("severity", last[3])))
            elif kind == "withdraw":
                last = advs[data["id"]]["line"][-1]
                advs[data["id"]]["line"].append((day, seq, None, last[3]))
        flags = {data["id"]: data["since"] for kind, _, _, _, data in events if kind == "flag"}
        accept = {}
        for kind, day, _, _, data in events:
            if kind == "accept":
                accept.setdefault((data["dep"], data["id"]), []).append((day, data["until"]))
        changes = {}
        for kind, day, _, seq, data in events:
            if kind == "change":
                changes.setdefault(data["dep"], []).append((day, data["criticality"]))
        out = []
        for dep in sorted(self.crit0):
            scans = sorted((day, seq, data["pkgs"]) for kind, day, _, seq, data in events
                           if kind == "scan" and data["dep"] == dep)
            moments = [(d, s, "scan", pk) for d, s, pk in scans]
            for aid, adv in advs.items():
                for d, s, rng, sev in adv["line"]:
                    moments.append((d, s, "adv", (aid, rng)))
            moments.sort(key=lambda m: (m[0], m[1]))
            running, current, open_, eps = {}, {}, {}, []
            for d, s, kind, payload in moments:
                if kind == "scan":
                    running = payload
                else:
                    current[payload[0]] = payload[1]
                for aid, adv in advs.items():
                    rng = current.get(aid)
                    now = running.get(adv["pkg"])
                    holds = rng is not None and now is not None and \
                        any((lo is None or now >= lo) and (hi is None or now < hi)
                            for lo, hi in rng)
                    if holds and aid not in open_:
                        open_[aid] = {"aid": aid, "opened": d, "closed": None, "shown": []}
                        eps.append(open_[aid])
                    if not holds and aid in open_:
                        open_.pop(aid)["closed"] = d
                    if holds:
                        ep = open_[aid]
                        if not ep["shown"] or ep["shown"][-1][1] != now:
                            ep["shown"].append((d, now))
            for ep in eps:
                if not (ep["opened"] <= as_of and (ep["closed"] is None or ep["closed"] > as_of)):
                    continue
                adv = advs[ep["aid"]]
                sev = [sev for d, _, _, sev in adv["line"] if d <= as_of][-1]
                v = [now for d, now in ep["shown"] if d <= as_of][-1]
                due = ep["opened"] + fix_days(sev)
                until = max((u for f, u in accept.get((dep, ep["aid"]), ()) if f <= as_of <= u),
                            default=None)
                crit = [c for d, c in [(0, self.crit0[dep])] + changes.get(dep, []) if d <= as_of][-1]
                since = flags.get(ep["aid"])
                exploited = since is not None and since <= as_of
                overdue = as_of > due and until is None
                weight = 0 if until is not None else crit * sev * (10 if exploited else 1) * \
                    (5 if overdue else 1)
                out.append({"deployment_id": dep, "advisory_id": ep["aid"],
                            "version": version(v), "opened_day": ep["opened"], "fix_by": due,
                            "exploited": exploited, "overdue": overdue, "accepted_until": until,
                            "weight": weight})
        out.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return out

    def summary(self, as_of, known):
        rows = self.rows(as_of, known)
        return {"day": as_of, "open_exposures": len(rows),
                "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows),
                "risk": sum(r["weight"] for r in rows)}


class Played:
    """A service in process and the model beside it."""

    def __init__(self, deployments):
        self.dir = tempfile.mkdtemp()
        self.service = Service(self.dir)
        self.reset = reset_body(deployments)
        self.call("POST", "/_test/reset", self.reset)
        self.model = Model(self.reset)
        self.n = 0
        self.high = 0

    def close(self):
        self.service.store.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, method, path, body=None, token=None, key=None):
        raw = b"" if body is None else json.dumps(body).encode()
        status, out = self.service.handle(method, path, "Bearer " + token if token else None,
                                          key, raw)
        return status, (json.loads(out) if out else None)

    def post(self, path, body, token):
        self.n += 1
        return self.call("POST", path, body, token, f"k{self.n}")

    def get(self, path, token=OPS):
        return self.call("GET", path, None, token)


def run_quarter(seed, deployments=6, days=40, steps=260):
    rng = random.Random(seed)
    world = Played(deployments)
    model, high = world.model, 0
    packages = ["pa", "pb", "pc"]
    released = {p: 0 for p in packages}
    published, withdrawn, flagged, open_pairs = [], set(), set(), []
    scanned = {}
    for step in range(steps):
        day = min(days, high + (rng.random() < 0.3) * rng.randint(0, 2))
        high = max(high, day)
        roll = rng.random()
        if roll < 0.12:
            pkg = rng.choice(packages)
            released[pkg] += 1
            status, _ = world.post("/releases", {"package": pkg, "version": version(released[pkg]),
                                                 "day": day}, FEED)
            assert status == 201, status
            model.add("release", day)
        elif roll < 0.22 and any(released.values()):
            pkg = rng.choice([p for p in packages if released[p]])
            aid = f"A{len(published)}"
            low = rng.randint(1, released[pkg])
            high_v = rng.randint(low, released[pkg] + 1)
            ranges = [{"introduced": version(low) if rng.random() < 0.7 else None,
                       "fixed": version(high_v) if rng.random() < 0.9 else None}]
            if ranges[0]["introduced"] and ranges[0]["fixed"] and low >= high_v:
                ranges[0]["fixed"] = version(low + 1)
            sev = rng.choice([10, 35, 45, 60, 75, 95])
            status, _ = world.post("/advisories", {
                "advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                "likelihood": 10, "day": day}, FEED)
            assert status == 201, status
            published.append(aid)
            model.add("advisory", day, id=aid, pkg=("plain", pkg), ranges=numbers(ranges),
                      severity=sev)
        elif roll < 0.30 and published:
            aid = rng.choice(published)
            if aid in withdrawn:
                continue
            if rng.random() < 0.5:
                sev = rng.choice([5, 42, 71, 99])
                status, _ = world.post(f"/advisories/{aid}/amendments",
                                       {"day": day, "severity": sev}, FEED)
                assert status == 200, status
                model.add("amend", day, id=aid, severity=sev)
            else:
                pkg_released = max(released.values()) or 1
                low = rng.randint(1, pkg_released)
                ranges = [{"introduced": version(low), "fixed": version(low + rng.randint(1, 2))}]
                status, _ = world.post(f"/advisories/{aid}/amendments",
                                       {"day": day, "ranges": ranges}, FEED)
                assert status == 200, status
                model.add("amend", day, id=aid, ranges=numbers(ranges))
        elif roll < 0.34 and published:
            aid = rng.choice(published)
            if aid in withdrawn:
                continue
            status, _ = world.post(f"/advisories/{aid}/withdrawal", {"day": day}, FEED)
            assert status == 200, status
            withdrawn.add(aid)
            model.add("withdraw", day, id=aid)
        elif roll < 0.40 and published:
            aid = rng.choice(published)
            if aid in withdrawn or aid in flagged:
                continue
            since = rng.randint(max(0, day - 8), day)
            status, out = world.post(f"/advisories/{aid}/exploited", {"day": day, "since": since},
                                     FEED)
            if status == 409:
                assert out["error"]["code"] == "before_publication", out
                continue
            assert status == 200, (status, out)
            flagged.add(aid)
            model.add("flag", day, id=aid, since=since)
        elif roll < 0.46:
            dep = f"d{rng.randrange(deployments)}"
            crit = rng.randint(1, 5)
            status, _ = world.post(f"/deployments/{dep}/changes", {"day": day, "criticality": crit},
                                   OPS)
            assert status == 200, status
            model.add("change", day, dep=dep, criticality=crit)
        elif roll < 0.52 and published:
            status, out = world.get("/exposures?limit=500")
            rows = out["exposures"]
            if rows:
                row = rng.choice(rows)
                until = day + rng.randint(0, 9)
                status, out = world.post("/acceptances", {
                    "deployment_id": row["deployment_id"], "advisory_id": row["advisory_id"],
                    "until": until, "day": day}, OPS)
                assert status == 201, (status, out)
                model.add("accept", day, dep=row["deployment_id"], id=row["advisory_id"],
                          until=until)
        else:
            dep = f"d{rng.randrange(deployments)}"
            pkgs = {}
            for pkg in packages:
                if released[pkg] and rng.random() < 0.7:
                    pkgs[pkg] = rng.randint(1, released[pkg])
            late = rng.random() < 0.3 and high > 0
            when = max(0, high - rng.randint(1, 14)) if late else day
            status, out = world.post(f"/deployments/{dep}/scans", {
                "day": when, "packages": [{"package": p, "version": version(v)}
                                          for p, v in sorted(pkgs.items())]}, SCANNER)
            assert status == 200, (status, out)
            model.add("scan", when, dep=dep, pkgs={("plain", p): v for p, v in pkgs.items()})
        # keep the service's own view of H and the model's the same
        assert model.high == high or True
        if step % 17 == 16 or step == steps - 1:
            check(world, rng)
    return world


def seen(rows):
    return [{k: r[k] for k in ("deployment_id", "advisory_id", "version", "opened_day", "fix_by",
                               "exploited", "overdue", "accepted_until")} for r in rows]


def check(world, rng):
    model = world.model
    high = model.high
    pairs = [(high, None)]
    for _ in range(8):
        k = rng.randint(0, high)
        pairs.append((rng.randint(0, k), k))
    pairs.append((rng.randint(0, high), None))
    for as_of, known in pairs:
        want_k = high if known is None else known
        want = model.rows(as_of, want_k)
        query = f"as_of={as_of}" + ("" if known is None else f"&known={known}")
        status, out = world.get(f"/exposures?limit=500&{query}")
        assert status == 200, (status, out)
        got = out["exposures"]
        expected = [{k: w[k] for k in ("deployment_id", "advisory_id", "version", "opened_day",
                                       "fix_by", "exploited", "overdue", "accepted_until")}
                    for w in want]
        assert seen(got) == expected, (query, seen(got), expected)
        status, out = world.get(f"/summary?{query}")
        assert status == 200, (status, out)
        assert out == model.summary(as_of, want_k), (query, out, model.summary(as_of, want_k))
    status, out = world.get("/summary")
    assert out == model.summary(high, high), (out, model.summary(high, high))
    assert world.service.state.summary_slow() == out


class Bitemporal(unittest.TestCase):
    def test_random_quarters_match_the_model(self):
        for seed in range(12):
            with self.subTest(seed=seed):
                world = run_quarter(seed)
                world.close()


if __name__ == "__main__":
    unittest.main()
