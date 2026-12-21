"""`releases.unreported` (design v4.1): the deployments whose last planned upgrades, from the
plans of days day-7 to day-1, are all still not carried out. Ranking input only; computed from
the stored plans and the scans, so it is the same after a restart and after an import.

Run from stage-4:  python -m unittest tests.test_api_unreported
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_api_stage4 import FEED, OPS, RESET, SCANNER, Base  # noqa: E402


class Unreported(Base):
    def world(self):
        for pkg in ("libz", "libq"):
            for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
                self.ok(self.post("/releases", {"package": pkg, "version": v, "day": 0}, FEED), 201)
            self.ok(self.post("/advisories", {
                "advisory_id": "A-" + pkg, "package": pkg,
                "ranges": [{"introduced": None, "fixed": "1.3.0"}], "severity": 60,
                "likelihood": 100, "day": 0}, FEED), 201)
        both = [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}]
        self.ok(self.post("/deployments/d1/scans", {"day": 5, "packages": both}, SCANNER), 200)
        for dep in ("d2", "d3"):
            self.ok(self.post(f"/deployments/{dep}/scans", {
                "day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCANNER), 200)
        plan = self.ok(self.post("/plans", {"day": 6, "slots": 10}), 201)["plan"]
        self.planned = {(u["deployment_id"], u["package"]): u["version"] for u in plan["upgrades"]}
        self.assertEqual({d for d, _ in self.planned}, {"d1", "d2", "d3"})
        self.assertEqual({p for d, p in self.planned if d == "d1"}, {"libz", "libq"})

    def unreported(self, day):
        return self.service._unreported(day)  # pylint: disable=protected-access

    def rescan(self, dep, versions, day):
        return self.ok(self.post(f"/deployments/{dep}/scans", {
            "day": day, "packages": [{"package": p, "version": v} for p, v in versions.items()]},
            SCANNER), 200)

    def test_empty_without_plans_and_outside_the_week(self):
        self.assertEqual(self.unreported(10), set())
        self.world()
        self.assertEqual(self.unreported(6), set())        # the plan of day 6 is not before day 6
        self.assertEqual(self.unreported(7), {"d1", "d2", "d3"})
        self.assertEqual(self.unreported(13), {"d1", "d2", "d3"})
        self.assertEqual(self.unreported(14), set())       # day - 7 = 7 > 6

    def test_a_carried_out_missing_or_partial_upgrade(self):
        self.world()
        both_old = {"libz": "1.0.0", "libq": "1.0.0"}
        # d1 did one of its two upgrades, d2 did its upgrade, d3 moved but not as far as planned
        self.rescan("d1", {"libz": self.planned[("d1", "libz")], "libq": "1.0.0"}, 8)
        self.rescan("d2", {"libz": self.planned[("d2", "libz")]}, 8)
        self.rescan("d3", {"libz": "1.1.0"} if self.planned[("d3", "libz")] > "1.1.0" else {"libz": "1.0.0"}, 8)
        self.assertEqual(self.unreported(9), {"d3"})
        # a package that is gone from the scan disqualifies too
        self.rescan("d3", {"libq": "1.0.0"}, 9)
        self.assertEqual(self.unreported(10), set())
        self.rescan("d1", both_old, 10)
        self.assertEqual(self.unreported(11), {"d1"} if self.planned[("d1", "libz")] > "1.0.0" else set())

    def test_the_latest_plan_listing_the_deployment_decides(self):
        self.world()
        self.rescan("d1", {"libz": "1.3.0", "libq": "1.3.0"}, 7)
        self.assertEqual(self.unreported(8), {"d2", "d3"})
        # a new plan that lists d2 again replaces the older one
        plan = self.ok(self.post("/plans", {"day": 9, "slots": 10}), 201)["plan"]
        listed = {u["deployment_id"] for u in plan["upgrades"]}
        self.assertTrue({"d2", "d3"} <= listed)
        self.assertEqual(self.unreported(10), {"d2", "d3"})

    def test_a_late_scan_that_becomes_the_latest_inventory_counts(self):
        self.world()
        self.rescan("d1", {"libz": "1.0.0", "libq": "1.0.0"}, 8)
        self.assertEqual(self.unreported(9), {"d1", "d2", "d3"})
        late = self.rescan("d3", {"libz": self.planned[("d3", "libz")]}, 7)       # day 7 < 8: late
        self.assertIsNotNone(late)
        self.assertEqual(self.unreported(9), {"d1", "d2"})

    def test_the_planner_receives_it_and_it_survives_restart_and_import(self):
        self.world()
        self.rescan("d2", {"libz": self.planned[("d2", "libz")]}, 8)
        want = {"d1", "d3"}
        self.assertEqual(self.unreported(9), want)
        seen = []
        original = self.service._run_planner  # pylint: disable=protected-access

        def spy(mod, day, slots, shared):
            seen.append(set(shared.unreported))
            return original(mod, day, slots, shared)
        self.service._run_planner = spy  # pylint: disable=protected-access
        self.ok(self.post("/plans", {"day": 9, "slots": 10}), 201)
        self.assertTrue(seen and all(s == want for s in seen), seen)
        del self.service._run_planner

        before = self.unreported(10)
        self.service.store.db.close()
        self.open()
        self.assertEqual(self.unreported(10), before)
        _, doc = self.call("GET", "/_test/export")
        self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)
        self.assertEqual(self.unreported(10), set())
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.unreported(10), before)
        self.service.store.db.close()
        self.open()
        self.assertEqual(self.unreported(10), before)


if __name__ == "__main__":
    unittest.main()
