"""Stage-3 API checks: requirements, `via`, reading the past (`as_of`), the stage-2 import.

Run from stage-3:  python -m unittest discover -s tests -p "test_api*.py"
"""
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import service as service_mod  # noqa: E402
from test_api import FEED, OPS, RESET, SCANNER, Base  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "stage2_export.json")


def need(package, low=None, high=None):
    return {"package": package, "range": {"introduced": low, "fixed": high}}


def adv(advisory_id, package, fixed, ecosystem="wren", severity=80, day=0, low=None):
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": low, "fixed": fixed}], "severity": severity,
            "likelihood": 100, "day": day}


class Wren(Base):
    def release(self, package, version, *requires, day=0, expect=201):
        status, body = self.post(FEED, "/releases", {
            "ecosystem": "wren", "package": package, "version": version, "day": day,
            "requires": list(requires)})
        self.assertEqual(status, expect, body)
        return body

    def scan(self, dep, day=0, **running):
        status, body = self.post(SCANNER, f"/deployments/{dep}/scans", {"day": day, "packages": [
            {"ecosystem": "wren", "package": p, "version": v} for p, v in sorted(running.items())]})
        self.assertEqual(status, 200, body)

    def exposures(self, query="", token=OPS):
        status, body = self.get(token, "/exposures" + query)
        self.assertEqual(status, 200, body)
        return body["exposures"]


class Requires(Wren):
    def test_the_release_record_shows_what_it_requires(self):
        want = [need("libz", "1.0.0", "2.0.0"), need("tool", None, "3.1.0-rc.1+b"), need("w", "1.0.0")]
        made = self.release("api", "1.0.0", *want)["release"]
        self.assertEqual(made["requires"], want)                  # as published, in order
        self.assertEqual(self.release("libz", "1.0.0")["release"]["requires"], [])
        plain = self.post(FEED, "/releases", {"package": "x", "version": "1.0.0", "day": 0})[1]
        self.assertEqual(plain["release"]["requires"], [])
        # the requirements are in the release's own ecosystem
        status, body = self.post(FEED, "/releases", {
            "ecosystem": "heron", "package": "h", "version": "1.0", "day": 0,
            "requires": [need("libz", "1.0", "2.0.0")]})
        self.assertEqual((status, body["release"]["requires"]), (201, [need("libz", "1.0", "2.0.0")]))

    def test_refused_requirements(self):
        def refused(requires, ecosystem="wren", package="api", version="1.0.0"):
            body = {"ecosystem": ecosystem, "package": package, "version": version, "day": 0,
                    "requires": requires}
            return self.post(FEED, "/releases", body)[0]
        self.assertEqual(refused([need("api", "1.0.0")]), 422)               # its own package
        self.assertEqual(refused([need("libz"), need("libz", "1.0.0")]), 422)  # twice
        self.assertEqual(refused([need(f"p{i}") for i in range(11)]), 422)     # more than 10
        self.assertEqual(refused([need(f"p{i}") for i in range(10)]), 201)
        self.assertEqual(refused([need("libz", "1.0")], version="1.0.1"), 422)  # not a wren version
        self.assertEqual(refused([need("libz", "2.0.0", "1.0.0")], version="1.0.2"), 422)
        self.assertEqual(refused([need("libz", "1.0.0", "1.0.0")], version="1.0.3"), 422)
        self.assertEqual(refused([need("Libz")], version="1.0.4"), 422)         # not a name
        self.assertEqual(refused("libz", version="1.0.5"), 422)
        self.assertEqual(refused(None, version="1.0.6"), 422)
        self.assertEqual(refused([{"package": "libz"}], version="1.0.7"), 422)
        self.assertEqual(refused([{"package": "libz", "range": {"introduced": None}}],
                                 version="1.0.8"), 422)
        self.assertEqual(refused([{"package": "libz", "range": {"introduced": None, "fixed": None},
                                   "x": 1}], version="1.0.9"), 422)
        self.assertEqual(refused([{"package": "libz", "range": []}], version="1.1.0"), 422)
        # a requirement may be open at both ends and may name a package with no release
        self.assertEqual(refused([need("nothing-yet")], version="1.1.1"), 201)
        self.assertEqual(refused([need("a", "1.0.0-rc.1", "1.0.0")], version="1.1.2"), 201)

    def test_a_repeat_with_the_same_requirements_replays_and_different_ones_do_not(self):
        body = {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                "requires": [need("libz", "1.0.0")]}
        first = self.post(FEED, "/releases", body, "same")
        self.assertEqual(self.post(FEED, "/releases", body, "same"), first)
        other = dict(body, requires=[need("libz", "1.0.1")])
        self.assertEqual(self.post(FEED, "/releases", other, "same")[1]["error"]["code"],
                         "idempotency_key_reuse")
        self.assertEqual(self.post(FEED, "/releases", other)[1]["error"]["code"], "already_released")


class Via(Wren):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0"):
            self.release("libz", version)
        self.release("api", "1.0.0", need("libz", "1.0.0", "2.0.0"))
        self.release("worker", "1.0.0", need("libz", "1.0.0"))
        self.release("tool", "1.0.0", need("api"))
        self.release("lone", "1.0.0")
        self.assertEqual(self.post(FEED, "/advisories", adv("A1", "libz", "1.1.0"))[0], 201)
        self.assertEqual(self.post(FEED, "/advisories", adv("A2", "api", "1.1.0"))[0], 201)

    def via(self, dep="d3"):
        return {(e["advisory_id"]): e["via"] for e in self.exposures(f"?deployment_id={dep}")}

    def test_names_of_the_top_level_packages_in_order(self):
        self.scan("d3", api="1.0.0", worker="1.0.0", libz="1.0.0", lone="1.0.0")
        self.assertEqual(self.via(), {"A1": ["api", "worker"], "A2": ["api"]})

    def test_it_follows_requirements_through_other_packages(self):
        self.scan("d3", tool="1.0.0", api="1.0.0", libz="1.0.0")
        self.assertEqual(self.via(), {"A1": ["tool"], "A2": ["tool"]})

    def test_a_top_level_package_reaches_itself(self):
        self.scan("d3", api="1.0.0")
        self.assertEqual(self.via(), {"A2": ["api"]})

    def test_a_requirement_need_not_hold_to_count(self):
        # libz 1.0.0 is outside nothing here; api needs libz in [1.0.0, 2.0.0) and runs libz 2.x
        self.release("libz", "2.0.0")
        self.scan("d3", api="1.0.0", libz="2.0.0")
        self.assertEqual(self.via(), {"A2": ["api"]})        # libz 2.0.0 is no longer exposed
        self.scan("d3", day=1, api="1.0.0", libz="1.0.0")
        self.assertEqual(self.via(), {"A1": ["api"], "A2": ["api"]})

    def test_what_nothing_requires_is_top_level_and_a_cycle_has_no_top(self):
        self.release("ping", "1.0.0", need("pong"))
        self.release("pong", "1.0.0", need("ping"))
        self.assertEqual(self.post(FEED, "/advisories", adv("A3", "pong", "2.0.0"))[0], 201)
        self.scan("d3", ping="1.0.0", pong="1.0.0")
        self.assertEqual(self.via(), {"A3": []})
        self.scan("d3", day=1, ping="1.0.0", pong="1.0.0", lone="1.0.0")
        self.assertEqual(self.via(), {"A3": []})

    def test_via_changes_with_the_scan_and_reads_back_in_every_view(self):
        self.scan("d3", api="1.0.0", libz="1.0.0")
        self.assertEqual(self.via(), {"A1": ["api"], "A2": ["api"]})
        self.scan("d3", day=1, api="1.0.0", worker="1.0.0", libz="1.0.0")
        self.assertEqual(self.via(), {"A1": ["api", "worker"], "A2": ["api"]})
        self.assertEqual(self.via(), {e["advisory_id"]: e["via"]
                                      for e in self.exposures("", "tok-t1") if e["deployment_id"] == "d3"})

    def test_an_advisory_published_later_sees_the_via_of_the_scan(self):
        self.scan("d3", api="1.0.0", worker="1.0.0", libz="1.0.0")
        self.assertEqual(self.post(FEED, "/advisories", adv("A4", "worker", "2.0.0", day=1))[0], 201)
        self.assertEqual(self.via()["A4"], ["worker"])

    def test_ecosystems_do_not_mix(self):
        self.post(FEED, "/releases", {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0})
        self.scan("d3", api="1.0.0", libz="1.0.0")
        self.post(SCANNER, "/deployments/d3/scans", {"day": 1, "packages": [
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"}]})
        got = {(e["ecosystem"], e["advisory_id"]): e["via"] for e in self.exposures("?deployment_id=d3")}
        self.assertEqual(got, {("wren", "A1"): ["api"], ("wren", "A2"): ["api"]})


class Past(Wren):
    """Two weeks in which a deployment's version, its via, an advisory's exploit flag and the
    day the exposure falls overdue all change."""

    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release("libz", version)
        self.release("api", "1.0.0", need("libz", "1.0.0", "1.2.0"))
        self.assertEqual(self.post(FEED, "/advisories", adv("A1", "libz", "1.2.0", severity=95, day=1))[0], 201)
        self.scan("d1", day=1, libz="1.0.0")                       # opens A1 on d1, fix_by 8
        self.scan("d1", day=3, libz="1.1.0", api="1.0.0")          # new version, via changes
        self.assertEqual(self.post(FEED, "/advisories/A1/exploited", {"day": 5})[0], 200)
        self.assertEqual(self.post(OPS, "/deployments/d1/changes", {"day": 6, "criticality": 5})[0], 200)
        self.scan("d1", day=9, libz="1.2.0", api="1.0.0")          # closes it
        self.scan("d1", day=12, libz="1.0.0", api="1.0.0")         # opens a new one

    def at(self, day, query=""):
        return self.exposures(f"?as_of={day}{query}")

    def test_the_fleet_at_the_end_of_each_day(self):
        self.assertEqual(self.at(0), [])
        row = self.at(1)[0]
        self.assertEqual((row["version"], row["via"], row["opened_day"], row["fix_by"], row["exploited"],
                          row["overdue"]), ("1.0.0", ["libz"], 1, 8, False, False))
        self.assertEqual(self.at(2)[0]["version"], "1.0.0")
        three = self.at(3)[0]
        self.assertEqual((three["version"], three["via"], three["opened_day"]), ("1.1.0", ["api"], 1))
        self.assertEqual(self.at(4)[0]["exploited"], False)
        self.assertEqual(self.at(5)[0]["exploited"], True)
        self.assertEqual(self.at(8)[0]["overdue"], False)       # overdue once as_of passes fix_by
        self.assertEqual(self.at(9), [])                         # closed on day 9
        self.assertEqual(self.at(11), [])
        again = self.at(12)[0]
        self.assertEqual((again["opened_day"], again["version"], again["fix_by"], again["overdue"],
                          again["exploited"]), (12, "1.0.0", 19, False, True))
        self.assertEqual(self.exposures(), self.at(12))          # the latest day is the present

    def test_the_summary_at_the_end_of_each_day(self):
        want = {0: (0, 0, 0, 0), 1: (1, 0, 0, 95 * 1), 2: (1, 0, 0, 95), 3: (1, 0, 0, 95),
                4: (1, 0, 0, 95), 5: (1, 0, 1, 950), 6: (1, 0, 1, 4750), 7: (1, 0, 1, 4750),
                8: (1, 0, 1, 4750), 9: (0, 0, 0, 0), 10: (0, 0, 0, 0), 11: (0, 0, 0, 0),
                12: (1, 0, 1, 4750)}
        # d1 has criticality 3 until day 5, 5 from day 6
        want[1] = want[2] = want[3] = want[4] = (1, 0, 0, 3 * 95)
        want[5] = (1, 0, 1, 3 * 950)
        want[6] = want[7] = want[8] = (1, 0, 1, 5 * 950)
        want[12] = (1, 0, 1, 5 * 950)
        for day, (open_, overdue, exploited, risk) in want.items():
            got = self.get(OPS, f"/summary?as_of={day}")[1]
            self.assertEqual(got, {"day": day, "open_exposures": open_, "overdue": overdue,
                                   "exploited_open": exploited, "risk": risk}, day)
        self.assertEqual(self.get(OPS, "/summary?as_of=12")[1], self.get(OPS, "/summary")[1])

    def test_overdue_follows_the_day_asked_not_the_day_it_became_overdue(self):
        # nothing happens between day 12 and day 40, then the exposure is 21 days past due
        self.assertEqual(self.post(OPS, "/deployments/d2/changes", {"day": 40, "criticality": 2})[0], 200)
        self.assertEqual(self.get(OPS, "/summary?as_of=19")[1]["overdue"], 0)
        self.assertEqual(self.get(OPS, "/summary?as_of=20")[1]["overdue"], 1)
        self.assertEqual(self.get(OPS, "/summary?as_of=20")[1]["risk"], 5 * 950 * 5)
        self.assertEqual(self.get(OPS, "/summary?as_of=39")[1]["risk"], 5 * 950 * 5)
        self.assertEqual(self.at(20)[0]["overdue"], True)
        self.assertEqual(self.at(19)[0]["overdue"], False)
        self.assertEqual(self.get(OPS, "/summary")[1]["day"], 40)

    def test_a_deployment_as_it_stood(self):
        def dep(day):
            status, body = self.get(OPS, f"/deployments/d1?as_of={day}")
            self.assertEqual(status, 200, body)
            return body["deployment"]
        self.assertEqual((dep(0)["packages"], dep(0)["last_scan_day"], dep(0)["criticality"]), ([], None, 3))
        self.assertEqual(dep(2)["last_scan_day"], 1)
        self.assertEqual([p["version"] for p in dep(2)["packages"]], ["1.0.0"])
        self.assertEqual([(p["package"], p["version"]) for p in dep(4)["packages"]],
                         [("api", "1.0.0"), ("libz", "1.1.0")])
        self.assertEqual((dep(5)["criticality"], dep(6)["criticality"]), (3, 5))
        self.assertEqual((dep(8)["last_scan_day"], dep(9)["last_scan_day"]), (3, 9))
        self.assertEqual(dep(12), self.get(OPS, "/deployments/d1")[1]["deployment"])
        self.assertEqual(self.get("tok-t1", "/deployments/d1?as_of=2")[0], 200)
        self.assertEqual(self.get("tok-t2", "/deployments/d1?as_of=2")[0], 404)

    def test_windows_as_they_were(self):
        self.assertEqual(self.post(OPS, "/deployments/d1/changes", {"day": 14, "windows": [2, 4]})[0], 200)
        self.assertEqual(self.get(OPS, "/deployments/d1?as_of=13")[1]["deployment"]["windows"], [0])
        self.assertEqual(self.get(OPS, "/deployments/d1?as_of=14")[1]["deployment"]["windows"], [2, 4])

    def test_bad_as_of_is_422_after_limit_and_after(self):
        for bad in ("13", "-1", "x", "", "1.5", "1e1", "%201", "%D9%A3", "99999999999999999999"):
            self.assertEqual(self.get(OPS, f"/exposures?as_of={bad}")[0], 422, bad)
            self.assertEqual(self.get(OPS, f"/summary?as_of={bad}")[0], 422, bad)
            self.assertEqual(self.get(OPS, f"/deployments/d1?as_of={bad}")[0], 422, bad)
        self.assertEqual(self.get(OPS, "/exposures?as_of=12")[0], 200)
        # an unknown deployment in the path is 404 before the day is looked at
        self.assertEqual(self.get(OPS, "/deployments/zz?as_of=99")[0], 404)
        self.assertEqual(self.get(OPS, "/exposures?as_of=99&limit=0")[1]["error"]["code"], "validation_failed")
        self.assertEqual(self.get(OPS, "/exposures?as_of=99&deployment_id=zz")[0], 422)   # 422 before 404
        self.assertEqual(self.get(OPS, "/exposures?as_of=2&deployment_id=zz")[0], 404)
        self.assertEqual(self.get("tok-t1", "/summary?as_of=1")[0], 403)

    def test_every_other_parameter_applies_to_the_past(self):
        self.assertEqual(self.get(OPS, "/exposures?as_of=4&ecosystem=wren")[1]["exposures"][0]["package"], "libz")
        self.assertEqual(self.at(4, "&ecosystem=crane"), [])
        self.assertEqual(self.at(4, "&deployment_id=d2"), [])
        self.assertEqual(len(self.at(4, "&deployment_id=d1")), 1)
        self.assertEqual(self.at(4, "&limit=1&after=d1/A1"), [])
        self.assertEqual(len(self.at(4, "&limit=1&after=d0/A9")), 1)
        self.assertEqual(self.exposures("?as_of=4", "tok-t2"), [])
        self.assertEqual(len(self.exposures("?as_of=4", "tok-t1")), 1)

    def test_a_close_and_a_reopen_on_one_day_is_one_new_exposure(self):
        self.scan("d1", day=13, libz="1.2.0", api="1.0.0")
        self.scan("d1", day=13, libz="1.1.0", api="1.0.0")
        rows = self.at(13)
        self.assertEqual((len(rows), rows[0]["opened_day"], rows[0]["version"]), (1, 13, "1.1.0"))
        self.assertEqual(self.at(12)[0]["opened_day"], 12)


class EcosystemFilter(Wren):
    """Exposures of two ecosystems opening and closing over two weeks."""

    def test_an_ecosystem_filter_selects_the_same_rows_in_every_view(self):
        for version in ("1.0.0", "1.1.0"):
            self.release("libz", version)
            self.post(FEED, "/releases", {"package": "tool", "version": version, "day": 0})
        self.assertEqual(self.post(FEED, "/advisories", adv("A1", "libz", "1.1.0", day=1))[0], 201)
        self.assertEqual(self.post(FEED, "/advisories", {
            "advisory_id": "P1", "package": "tool", "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 70, "likelihood": 100, "day": 2})[0], 201)
        self.scan("d1", day=3, libz="1.0.0")
        for dep, day in (("d2", 4), ("d3", 5)):
            self.assertEqual(self.post(SCANNER, f"/deployments/{dep}/scans", {"day": day, "packages": [
                {"package": "tool", "version": "1.0.0"}]})[0], 200)
        self.assertEqual(self.post(SCANNER, "/deployments/d2/scans", {"day": 8, "packages": [
            {"package": "tool", "version": "1.1.0"}]})[0], 200)              # closes P1 on d2
        self.scan("d1", day=10, libz="1.1.0")                                # closes A1 on d1
        for day in range(0, 11):
            everything = self.exposures(f"?as_of={day}&limit=500")
            for eco in ("wren", "plain", "crane"):
                want = [r for r in everything if r["ecosystem"] == eco]
                self.assertEqual(self.exposures(f"?as_of={day}&limit=500&ecosystem={eco}"), want, (day, eco))
        self.assertEqual(len(self.exposures("?as_of=6&limit=500&ecosystem=plain")), 2)
        self.assertEqual(len(self.exposures("?as_of=9&limit=500&ecosystem=plain")), 1)
        live = self.exposures("?limit=500")
        self.assertEqual({r["ecosystem"] for r in live}, {"plain"})
        self.assertEqual(self.exposures("?ecosystem=plain&limit=500"), live)
        self.assertEqual(self.exposures("?ecosystem=wren"), [])
        self.assertEqual(self.exposures("?ecosystem=crane"), [])
        self.assertEqual(len(self.exposures("?ecosystem=plain&limit=1")), 1)


class PastIsWhatWasTold(unittest.TestCase):
    """A random quarter played in process; the service's reads of every past day are the
    reads it gave at the end of that day."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.svc = service_mod.Service(self.dir)

    def tearDown(self):
        self.svc.store.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, method, path, token, body=None, key=None):
        status, raw = self.svc.handle(method, path, "Bearer " + token, key,
                                      b"" if body is None else json.dumps(body).encode())
        return status, json.loads(raw)

    def read_all(self):
        rows, after = [], ""
        while True:
            status, body = self.call("GET", "/exposures?limit=7" + after, OPS)
            assert status == 200
            rows += body["exposures"]
            if not body["has_more"]:
                break
            last = body["exposures"][-1]
            after = f"&after={last['deployment_id']}/{last['advisory_id']}"
        return rows, self.call("GET", "/summary", OPS)[1], \
            {d: self.call("GET", f"/deployments/{d}", OPS)[1]["deployment"] for d in ("d1", "d2", "d3")}

    def test_random_quarter(self):
        status, _ = self.svc.handle("POST", "/_test/reset", None, None, json.dumps(RESET).encode())
        self.assertEqual(status, 204)
        rng = random.Random(3)
        packages = [f"p{i}" for i in range(6)]
        versions = {p: [] for p in packages}
        counter = [0]

        def post(token, path, body):
            counter[0] += 1
            return self.call("POST", path, token, body, f"k{counter[0]}")

        for p in packages:                                    # p0 .. p5; each later one requires earlier ones
            for v in range(4):
                wanted = [need(q, f"1.{rng.randint(0, 1)}.0", None if rng.random() < 0.5 else "1.3.0")
                          for q in rng.sample(packages[:packages.index(p)], min(packages.index(p), rng.randint(0, 2)))]
                post(FEED, "/releases", {"ecosystem": "wren", "package": p, "version": f"1.{v}.0",
                                         "day": 0, "requires": wanted})
                versions[p].append(f"1.{v}.0")
        told = {}
        advisories = 0
        for day in range(0, 30):
            for _ in range(rng.randint(0, 3)):
                kind = rng.random()
                if kind < 0.5:
                    dep = rng.choice(["d1", "d2", "d3"])
                    running = rng.sample(packages, rng.randint(0, 5))
                    post(SCANNER, f"/deployments/{dep}/scans", {"day": day, "packages": [
                        {"ecosystem": "wren", "package": p, "version": rng.choice(versions[p])}
                        for p in sorted(running)]})
                elif kind < 0.7 and advisories < 12:
                    advisories += 1
                    post(FEED, "/advisories", {
                        "advisory_id": f"A{advisories}", "ecosystem": "wren",
                        "package": rng.choice(packages), "day": day, "likelihood": 10,
                        "severity": rng.choice([10, 50, 75, 95]),
                        "ranges": [{"introduced": None, "fixed": f"1.{rng.randint(1, 3)}.0"}]})
                elif kind < 0.8 and advisories:
                    post(FEED, f"/advisories/A{rng.randint(1, advisories)}/exploited", {"day": day})
                else:
                    post(OPS, f"/deployments/{rng.choice(['d1', 'd2', 'd3'])}/changes",
                         {"day": day, "criticality": rng.randint(1, 5)})
            told[day] = self.read_all()
        highest = self.call("GET", "/summary", OPS)[1]["day"]
        self.assertGreater(len(told), 20)
        for day in sorted(told):
            rows, summary, deps = told[day]
            if day > highest:
                continue
            if day == highest:
                continue
            # the world's reads at the end of `day` are the ones recorded after its last request;
            # a day with no request there repeats the earlier state with its own weights
            got_rows, after = [], ""
            while True:
                status, body = self.call("GET", f"/exposures?as_of={day}&limit=5" + after, OPS)
                self.assertEqual(status, 200, body)
                got_rows += body["exposures"]
                if not body["has_more"]:
                    break
                last = body["exposures"][-1]
                after = f"&after={last['deployment_id']}/{last['advisory_id']}"
            def strip(rs):
                return [{k: v for k, v in r.items() if k != "overdue"} for r in rs]
            self.assertEqual(strip(got_rows), strip(rows), f"exposures as of day {day}")
            got_summary = self.call("GET", f"/summary?as_of={day}", OPS)[1]
            self.assertEqual({k: got_summary[k] for k in ("open_exposures", "exploited_open")},
                             {k: summary[k] for k in ("open_exposures", "exploited_open")}, day)
            self.assertEqual(got_summary["day"], day)
            for dep_id, want in deps.items():
                got = self.call("GET", f"/deployments/{dep_id}?as_of={day}", OPS)[1]["deployment"]
                self.assertEqual(got, want, f"{dep_id} as of day {day}")
        # a rebuilt service reads the same past
        before = [self.call("GET", f"/summary?as_of={d}", OPS)[1] for d in range(highest)]
        rows_before = self.call("GET", "/exposures?as_of=7&limit=500", OPS)[1]
        self.svc.store.db.close()
        again = service_mod.Service(self.dir)
        self.svc = again
        self.assertEqual([self.call("GET", f"/summary?as_of={d}", OPS)[1] for d in range(highest)], before)
        self.assertEqual(self.call("GET", "/exposures?as_of=7&limit=500", OPS)[1], rows_before)


class Stage2Import(Base):
    @staticmethod
    def load():
        with open(FIXTURE, encoding="utf-8") as handle:
            return json.load(handle)

    def raw(self, token, path, body, key):
        status, data = self.srv.call("POST", path, body, token, key)
        return status, data

    def test_a_stage2_export_is_imported_and_the_quarter_continues(self):
        fixture = self.load()
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        status, summary = self.get(OPS, "/summary")
        self.assertEqual((status, summary), (200, fixture["after"][0][1]))
        rows = self.get(OPS, "/exposures")[1]["exposures"]
        want = fixture["after"][1][1]["exposures"]
        self.assertEqual([{k: v for k, v in r.items() if k not in ("via", "accepted_until")} for r in rows], want)
        # nothing required anything: every package is top-level
        self.assertTrue(all(r["via"] == [r["package"]] for r in rows))
        self.assertEqual(self.get(OPS, "/deployments/d1")[1], fixture["after"][2][1])
        self.assertEqual(self.get(OPS, "/deployments/d2")[1], fixture["after"][3][1])
        # a later release may require; the quarter goes on
        highest = summary["day"]
        status, body = self.post("feed-2", "/releases", {"ecosystem": "wren", "package": "api", "version": "2.0.0",
                                                         "day": highest, "requires": [need("libz", "1.1.0")]})
        self.assertEqual((status, body["release"]["requires"]), (201, [need("libz", "1.1.0")]))

    def test_responses_completed_before_the_export_are_repeated_exactly(self):
        fixture = self.load()
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        tokens = {"feed-token": "feed-2"}
        import http.client
        for call in fixture["calls"]:
            conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
            conn.request("POST", call["path"], json.dumps(call["body"]), {
                "Authorization": "Bearer " + tokens.get(call["token"], call["token"]),
                "Idempotency-Key": call["key"]})
            resp = conn.getresponse()
            text = resp.read().decode()
            conn.close()
            self.assertEqual((resp.status, text), (call["status"], call["response"]), call["key"])
        self.assertEqual(self.post(OPS, "/plans", {"day": 7, "slots": 2})[1]["error"]["code"], "stale_time")

    def test_as_of_may_not_reach_before_the_export(self):
        fixture = self.load()
        highest = fixture["document"]["highest_day"]
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        for path in ("/summary", "/exposures", "/deployments/d1"):
            self.assertEqual(self.get(OPS, f"{path}?as_of={highest - 1}")[0], 422, path)
            self.assertEqual(self.get(OPS, f"{path}?as_of={highest}")[0], 200, path)
            self.assertEqual(self.get(OPS, f"{path}?as_of={highest + 1}")[0], 422, path)
        # after a day later, the days from the export on can be read
        self.post("feed-2", "/releases", {"package": "libz", "version": "1.0.0", "day": highest + 2})
        self.assertEqual(self.get(OPS, f"/summary?as_of={highest + 1}")[1]["day"], highest + 1)
        self.assertEqual(self.get(OPS, f"/summary?as_of={highest - 1}")[0], 422)
        # the floor survives a crash
        self.srv.kill()
        self.srv.start()
        self.assertEqual(self.get(OPS, f"/summary?as_of={highest - 1}")[0], 422)
        self.assertEqual(self.get(OPS, f"/summary?as_of={highest}")[0], 200)

    def test_a_stage3_export_round_trips_with_its_floor_and_its_past(self):
        fixture = self.load()
        highest = fixture["document"]["highest_day"]
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        self.post("feed-2", "/releases", {"package": "x", "version": "1.0.0", "day": highest + 3})
        status, doc = self.srv.call("GET", "/_test/export")
        self.assertEqual((status, doc["version"], doc["as_of_floor"]), (200, 4, highest))
        reads = ["/summary", f"/summary?as_of={highest + 1}", "/exposures", "/deployments/d2"]
        before = [self.get(OPS, p) for p in reads]
        self.assertEqual(self.srv.call("POST", "/_test/reset", RESET)[0], 204)
        self.assertEqual(self.srv.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual([self.get(OPS, p) for p in reads], before)
        self.assertEqual(self.get(OPS, f"/summary?as_of={highest - 1}")[0], 422)

    def test_a_stage3_document_with_a_bad_floor_or_digest_is_refused(self):
        fixture = self.load()
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        _, doc = self.srv.call("GET", "/_test/export")
        before = self.get(OPS, "/summary")
        bad = dict(doc, as_of_floor=doc["as_of_floor"] + 1)
        self.assertEqual(self.srv.call("POST", "/_test/import", bad)[0], 422)
        bad = dict(doc)
        bad["events"] = doc["events"][:-1]
        self.assertEqual(self.srv.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.get(OPS, "/summary"), before)


class Stage1ImportStillWorks(Base):
    def test_a_stage1_export(self):
        path = os.path.join(HERE, "fixtures", "stage1_export.json")
        with open(path, encoding="utf-8") as handle:
            fixture = json.load(handle)
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        self.assertEqual(self.get(OPS, "/summary")[1], fixture["after"][0][1])
        highest = fixture["document"]["highest_day"]
        self.assertEqual(self.get(OPS, f"/summary?as_of={highest - 1}")[0], 422)


if __name__ == "__main__":
    unittest.main()
