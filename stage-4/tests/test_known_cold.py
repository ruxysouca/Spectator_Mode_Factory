"""Reads of the past as known earlier (`known` below the highest day) do not rebuild
deployments they do not show: a summary reads the changes each late scan made, a listing builds
only the deployments of the page. Correctness against a brute-force model is in test_bitemporal.

Run from stage-4:  python -m unittest tests.test_known_cold
"""
import json
import os
import random
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from service import Service  # noqa: E402
from state import State  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
DEPS, PACKAGES, DAYS = 60, 8, 40


class Cold(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.service = service = Service(cls.dir)
        rng = random.Random(7)
        service.handle("POST", "/_test/reset", None, None, json.dumps({
            "teams": [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(4)],
            "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 4}", "criticality": 1 + i % 5,
                             "windows": [i % 7]} for i in range(DEPS)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}).encode())
        cls.n = 0
        packages = [f"lib{i}" for i in range(PACKAGES)]
        for p in packages:
            for m in range(10):
                cls.post("/releases", {"package": p, "version": f"1.{m}.0", "day": 0}, FEED)
        for d in range(DEPS):
            cls.post(f"/deployments/d{d:03}/scans", {"day": 0, "packages": [
                {"package": p, "version": "1.5.0"} for p in packages]}, SCANNER)
        for a in range(3 * PACKAGES):
            cls.post("/advisories", {"advisory_id": f"A{a:02}", "package": packages[a % PACKAGES],
                                     "ranges": [{"introduced": None, "fixed": "1.9.0"}],
                                     "severity": rng.choice([20, 60, 95]), "likelihood": 10,
                                     "day": 0}, FEED)
        for day in range(1, DAYS + 1):
            for _ in range(8):
                late = rng.random() < 0.6 and day > 1
                when = max(0, day - rng.randint(1, 14)) if late else day
                cls.post(f"/deployments/d{rng.randrange(DEPS):03}/scans", {"day": when, "packages": [
                    {"package": p, "version": f"1.{rng.choice([5, 5, 6, 9])}.0" if i == 0 else "1.5.0"}
                    for i, p in enumerate(packages)]}, SCANNER)
            if day % 5 == 0:
                cls.post(f"/advisories/A{rng.randrange(3 * PACKAGES):02}/exploited",
                         {"day": day, "since": day - 3}, FEED, ok=(200, 201, 409))
        cls.state = service.state

    @classmethod
    def post(cls, path, body, token, ok=(200, 201)):
        cls.n += 1
        status, out = cls.service.handle("POST", path, "Bearer " + token, f"k{cls.n}",
                                         json.dumps(body).encode())
        assert status in ok, (path, status, out)

    @classmethod
    def tearDownClass(cls):
        cls.service.store.db.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def get(self, path, token=OPS):
        status, out = self.service.handle("GET", path, "Bearer " + token, None, b"")
        self.assertEqual(status, 200, out)
        return json.loads(out)

    def pairs(self, count):
        hw = self.state.hw
        rng = random.Random(count)
        found = set()
        while len(found) < count:
            as_of = rng.randint(5, hw - 17)
            found.add((as_of, as_of + rng.randint(0, 16)))
        return sorted(found)

    def test_the_world_has_late_scans_to_read_around(self):
        self.assertGreater(len(self.state.late_scans), 100)
        self.assertEqual(len(self.state.late_recs), len(self.state.late_scans))

    def test_summaries_of_the_past_as_known_build_no_deployment(self):
        self.state.lanes.clear()
        started = time.monotonic()
        for as_of, known in self.pairs(100):
            self.get(f"/summary?as_of={as_of}&known={known}")
        took = time.monotonic() - started
        self.assertEqual(len(self.state.lanes), 0)
        self.assertLess(took, 5.0, f"100 cold known summaries took {took:.2f}s")

    def test_a_listing_builds_only_the_deployments_it_shows(self):
        self.state.lanes.clear()
        for as_of, known in self.pairs(40):
            doc = self.get(f"/exposures?limit=5&as_of={as_of}&known={known}")
            self.assertLessEqual(len(doc["exposures"]), 5)
        # five rows at most come from the first few deployments in order: far fewer lanes
        # than the deployments with late scans in those windows
        self.assertLess(len(self.state.lanes), 40 * 3)

    def test_a_replayed_log_has_the_summary_the_requests_built(self):
        reset, events, _ = self.service.store.load()
        other = State(reset)
        other.replay(events)
        self.assertEqual(other.hw, self.state.hw)
        for day in range(0, self.state.hw + 60):
            self.assertEqual(other._total(day), self.state._total(day), day)  # pylint: disable=protected-access
        self.assertEqual(other.summary(), self.state.summary())
        for as_of, known in self.pairs(20):
            self.assertEqual(other.summary_at(as_of, known), self.state.summary_at(as_of, known))

    def test_the_known_summary_is_what_a_full_listing_adds_up_to(self):
        for as_of, known in self.pairs(12):
            rows, after = [], ""
            while True:
                doc = self.get(f"/exposures?limit=500&as_of={as_of}&known={known}"
                               + (f"&after={after}" if after else ""))
                rows += doc["exposures"]
                if not doc["has_more"]:
                    break
                last = doc["exposures"][-1]
                after = f"{last['deployment_id']}/{last['advisory_id']}"
            summary = self.get(f"/summary?as_of={as_of}&known={known}")
            self.assertEqual(summary["open_exposures"], len(rows), (as_of, known))
            self.assertEqual(summary["overdue"], sum(r["overdue"] for r in rows), (as_of, known))
            self.assertEqual(summary["exploited_open"], sum(r["exploited"] for r in rows), (as_of, known))


if __name__ == "__main__":
    unittest.main()
