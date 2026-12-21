"""Stage-3 plans: requirements that must hold after a deployment's upgrades, and the set of
upgrades that rule 4 and the starting policy look for. In process, with fake planners."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import baseline  # noqa: E402
import service as service_mod  # noqa: E402
import vers  # noqa: E402
from test_api import FEED, OPS, RESET, SCANNER  # noqa: E402


def need(package, low=None, high=None):
    return {"package": package, "range": {"introduced": low, "fixed": high}}


def key(version):
    return vers.parse("wren", version)


def pk(name):
    return ("wren", name)


class Plans(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.svc = service_mod.Service(self.dir)
        self.saved = service_mod._planner
        self.n = 0
        self.assertEqual(self.svc.handle("POST", "/_test/reset", None, None, json.dumps(RESET).encode())[0], 204)

    def tearDown(self):
        service_mod._planner = self.saved
        self.svc.store.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, token, path, body, expect=(200, 201)):
        self.n += 1
        status, raw = self.svc.handle("POST", path, "Bearer " + token, f"k{self.n}", json.dumps(body).encode())
        self.assertIn(status, expect, raw)
        return json.loads(raw)

    def release(self, package, version, *requires):
        self.call(FEED, "/releases", {"ecosystem": "wren", "package": package, "version": version,
                                      "day": 0, "requires": list(requires)})

    def scan(self, dep="d3", **running):
        self.call(SCANNER, f"/deployments/{dep}/scans", {"day": 0, "packages": [
            {"ecosystem": "wren", "package": p, "version": v} for p, v in sorted(running.items())]})

    def advise(self, advisory_id, package, fixed, severity=80):
        self.call(FEED, "/advisories", {"advisory_id": advisory_id, "ecosystem": "wren", "package": package,
                                        "ranges": [{"introduced": None, "fixed": fixed}], "severity": severity,
                                        "likelihood": 100, "day": 0})

    def bundle_world(self):
        """The spec's example: libz, api and worker at 1.0.0 on d3 (open every day)."""
        for version in ("1.0.0", "1.1.0", "2.0.0"):
            self.release("libz", version)
        self.release("api", "1.0.0", need("libz", None, "1.1.0"))
        self.release("worker", "1.0.0", need("libz", None, "1.1.0"))
        self.release("api", "2.0.0", need("libz", "1.1.0", None))
        self.release("worker", "2.0.0", need("libz", "1.1.0", "2.0.0"))
        self.scan(libz="1.0.0", api="1.0.0", worker="1.0.0")
        self.advise("A1", "libz", "1.1.0")

    def plan(self, day, slots):
        return self.call(OPS, "/plans", {"day": day, "slots": slots})["plan"]["upgrades"]

    def planner(self, fn):
        return types.SimpleNamespace(Deployment=baseline.Deployment, Advisory=baseline.Advisory,
                                     Upgrade=baseline.Upgrade, plan=fn)

    def asked(self, fn, slots=3):
        service_mod._planner = self.planner(fn)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            made = self.svc._make_plan(0, slots)
        return made, err.getvalue()

    # ---- the spec's example ----------------------------------------------------------------

    def test_three_slots_move_both_clients_with_libz(self):
        self.bundle_world()
        got = {(u["package"], u["version"]) for u in self.plan(0, 3)}
        self.assertEqual(got, {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")})

    def test_two_slots_cannot_close_it_and_the_plan_may_be_empty(self):
        self.bundle_world()
        self.assertEqual(self.plan(0, 2), [])
        self.assertEqual(self.plan(1, 1), [])
        self.assertEqual(self.plan(2, 0), [])

    def test_the_oldest_version_rule_three_allows_not_libz_two(self):
        self.bundle_world()
        self.advise("A2", "libz", "2.0.0")          # now libz 1.1.0 is exposed too
        upgrades = self.plan(0, 3)
        self.assertEqual({(u["package"], u["version"]) for u in upgrades},
                         {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")})
        later = self.plan(1, 3)                     # libz 2.0.0 would break the worker: never offered
        self.assertNotIn(("libz", "2.0.0"), {(u["package"], u["version"]) for u in later})

    def test_a_single_upgrade_needs_no_bundle(self):
        for version in ("1.0.0", "1.1.0", "2.0.0"):
            self.release("libz", version)
        self.release("api", "1.0.0", need("libz", "1.0.0", "2.0.0"))
        self.advise("A1", "libz", "1.1.0")
        self.scan(api="1.0.0", libz="1.0.0")
        upgrades = self.plan(0, 1)                   # 2.0.0 is outside what api accepts
        self.assertEqual([(u["package"], u["version"]) for u in upgrades], [("libz", "1.1.0")])

    def test_what_is_not_installed_cannot_be_installed_to_make_room(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0", need("absent"))
        self.advise("A1", "libz", "1.1.0")
        self.scan(libz="1.0.0")
        self.assertEqual(self.plan(0, 5), [])

    # ---- the checks of the service ----------------------------------------------------------

    def test_a_plan_that_leaves_a_requirement_broken_is_replaced(self):
        self.bundle_world()
        broken = lambda *a: [baseline.Upgrade("d3", pk("libz"), key("1.1.0"))]
        made, err = self.asked(broken)
        self.assertIn("[plan-fallback]", err)
        self.assertEqual({(p, k) for _, p, k in made},
                         {(pk("libz"), key("1.1.0")), (pk("api"), key("2.0.0")), (pk("worker"), key("2.0.0"))})

    def test_an_underfilled_plan_is_replaced_when_a_set_would_close_an_exposure(self):
        self.bundle_world()
        made, err = self.asked(lambda *a: [], slots=3)
        self.assertIn("rule 3 or 4", err)
        self.assertEqual(len(made), 3)
        made, err = self.asked(lambda *a: [], slots=2)       # nothing fits in two: empty is right
        self.assertEqual((made, err), ([], ""))

    def test_a_valid_set_is_accepted_as_it_is(self):
        self.bundle_world()
        good = lambda *a: [baseline.Upgrade("d3", pk("worker"), key("2.0.0")),
                           baseline.Upgrade("d3", pk("api"), key("2.0.0")),
                           baseline.Upgrade("d3", pk("libz"), key("1.1.0"))]
        made, err = self.asked(good)
        self.assertEqual(err, "")
        self.assertEqual(len(made), 3)

    def test_a_plan_that_breaks_a_requirement_on_an_upgraded_package(self):
        self.bundle_world()
        # libz 2.0.0 would leave worker 2.0.0 outside [1.1.0, 2.0.0)
        bad = lambda *a: [baseline.Upgrade("d3", pk("libz"), key("2.0.0")),
                          baseline.Upgrade("d3", pk("api"), key("2.0.0")),
                          baseline.Upgrade("d3", pk("worker"), key("2.0.0"))]
        made, err = self.asked(bad)
        self.assertIn("[plan-fallback]", err)
        self.assertNotIn(key("2.0.0"), [k for _, p, k in made if p == pk("libz")])

    # ---- time limits: an unproven plan is filled, never trusted as proof ---------------------

    def test_a_timed_out_proof_fills_the_slots_with_upgrades_rule_three_allows(self):
        self.bundle_world()
        self.release("other", "1.0.0")
        self.release("other", "2.0.0")
        self.scan("d1", other="1.0.0")
        saved = service_mod.PLAN_SECONDS
        service_mod.PLAN_SECONDS = -1.0                   # the deadline has gone before any search
        try:
            made, err = self.asked(lambda *a: [], slots=3)
        finally:
            service_mod.PLAN_SECONDS = saved
        # the set (libz, api, worker) was not reached; the plan takes its slot with the one
        # upgrade that opens nothing and breaks nothing, and breaks no requirement
        self.assertEqual(made, [("d1", pk("other"), key("2.0.0"))])
        self.assertEqual(err, "")

    def test_fill_closes_exposures_first_and_leaves_requirements_alone(self):
        self.bundle_world()
        self.release("lone", "1.0.0")
        self.release("lone", "1.1.0")
        self.release("other", "1.0.0")
        self.release("other", "2.0.0")
        self.scan("d1", lone="1.0.0", other="1.0.0")
        self.advise("A9", "lone", "1.1.0")
        self.advise("A8", "other", "1.5.0")               # other 2.0.0 stays outside it
        got = self.svc._fill(0, 2, [])
        self.assertEqual(got, [("d1", pk("lone"), key("1.1.0")), ("d1", pk("other"), key("2.0.0"))])
        self.assertEqual(self.svc._fill(0, 1, []), [("d1", pk("lone"), key("1.1.0"))])
        # a plan that already holds the three-set keeps it, whatever the slots
        three = [("d3", pk("libz"), key("1.1.0")), ("d3", pk("api"), key("2.0.0")),
                 ("d3", pk("worker"), key("2.0.0"))]
        self.assertEqual(self.svc._fill(0, 3, three)[:3], three)

    def test_a_search_cut_short_is_not_a_no(self):
        self.bundle_world()
        shared = self.svc._shared(0.0)                    # expired
        self.assertTrue(shared.expired())
        self.assertEqual(self.svc._witness(0, 3, {}, set(), shared), ("unknown", None))
        self.assertIsNone(self.svc._verify_plan(0, 3, [], shared))
        # given time, the same question has a witness (so the empty plan is wrong)
        self.assertIs(self.svc._verify_plan(0, 3, [], self.svc._shared(None)), False)

    def test_the_planner_and_the_check_share_the_memo(self):
        self.bundle_world()
        seen = []

        def spy(day, slots, deployments, releases, advisories, fix_by, requires):
            seen.append(releases)
            got = service_mod.bundle(deployments["d3"].packages, {}, pk("libz"),
                                     (key("1.1.0"),), releases, requires, set(), slots)
            return [baseline.Upgrade("d3", p, k) for p, k in got.items()]

        made, err = self.asked(spy)
        self.assertEqual((len(made), err), (3, ""))
        self.assertIsInstance(seen[0], service_mod.Shared)
        self.assertGreaterEqual(seen[0].misses, 1)

    def test_a_queued_request_fills_every_slot_cheaply_or_searches_on(self):
        self.bundle_world()
        self.release("other", "1.0.0")
        self.release("other", "2.0.0")
        self.scan("d1", other="1.0.0")
        asked = []
        service_mod._planner = self.planner(lambda *a: asked.append(1) or [])
        self.svc.arrived = service_mod.time.monotonic() - 5.0        # it queued for 5 s
        try:
            # one slot: the short fill takes it (rule 4 holds for a full plan), nothing is searched
            made = self.svc._make_plan(0, 1)
            self.assertEqual((asked, made), ([], [("d1", pk("other"), key("2.0.0"))]))
            # three slots: the fill cannot reach them, so the search runs and finds the set that
            # closes the exposure; an underfilled answer would break rule 4
            made = self.svc._make_plan(0, 3)
        finally:
            self.svc.arrived = None
        self.assertEqual(len(asked), 1)
        self.assertEqual({(p, k) for _, p, k in made},
                         {(pk("libz"), key("1.1.0")), (pk("api"), key("2.0.0")), (pk("worker"), key("2.0.0"))})
        self.assertEqual(self.svc.arrived, None)

    def test_a_timeout_never_leaves_a_joint_set_unused(self):
        self.bundle_world()
        service_mod._planner = self.planner(lambda *a: [])
        saved = service_mod.PLAN_SECONDS
        service_mod.PLAN_SECONDS = -1.0                  # every proof starts past its deadline
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                made = self.svc._make_plan(0, 3)
                nothing = self.svc._make_plan(0, 2)      # two slots: no set fits, empty is right
        finally:
            service_mod.PLAN_SECONDS = saved
        self.assertEqual({(p, k) for _, p, k in made},
                         {(pk("libz"), key("1.1.0")), (pk("api"), key("2.0.0")), (pk("worker"), key("2.0.0"))})
        self.assertEqual(nothing, [])

    def test_shared_free_targets_cost_nothing_at_capacity(self):
        self.bundle_world()
        self.scan("d1", libz="1.0.0", api="1.0.0", worker="1.0.0")
        # d1 runs the same: its three upgrades are the same three (package, version) pairs
        made, err = self.asked(lambda *a: [], slots=3)
        self.assertEqual(len([u for u in made if u[0] == "d1"]), 3)
        self.assertEqual(len(made), 6)
        self.assertEqual(err.count("[plan-fallback]"), 1)


class Baseline(unittest.TestCase):
    """baseline.plan on plain data."""

    def test_walks_again_after_a_walk_that_added_something(self):
        # b's upgrade is allowed only once a has moved: the second walk picks it up
        running = {pk("a"): key("1.0.0"), pk("b"): key("1.0.0")}
        releases = {pk("a"): (key("1.0.0"), key("2.0.0")), pk("b"): (key("1.0.0"), key("2.0.0"))}
        requires = {(pk("b"), key("2.0.0")): ((pk("a"), key("2.0.0"), None),)}
        deployments = {"d": baseline.Deployment(3, (0,), running)}
        advisories = {"A": baseline.Advisory(pk("b"), ((None, key("2.0.0")),), 50, 0, None),
                      "B": baseline.Advisory(pk("a"), ((None, key("2.0.0")),), 40, 0, None)}
        # A (higher weight) is first on the list, but b 2.0.0 needs a 2.0.0, which B brings
        out = baseline.plan(0, 2, deployments, releases, advisories,
                            {("d", "A"): 90, ("d", "B"): 90}, requires)
        self.assertEqual({(u.package, u.version) for u in out},
                         {(pk("a"), key("2.0.0")), (pk("b"), key("2.0.0"))})

    def test_an_expired_deadline_stops_the_walk_with_what_is_valid_so_far(self):
        import deps
        releases = deps.Shared({pk("a"): (key("1.0.0"), key("2.0.0"))}, {}, deadline=0.0)   # long past
        deployments = {f"d{i:03}": baseline.Deployment(3, (0,), {pk("a"): key("1.0.0")}) for i in range(200)}
        advisories = {"A": baseline.Advisory(pk("a"), ((None, key("2.0.0")),), 50, 0, None)}
        fix_by = {(d, "A"): 90 for d in deployments}
        out = baseline.plan(0, 500, deployments, releases, advisories, fix_by, releases.requires)
        self.assertLess(len(out), 200)
        self.assertTrue(all((u.package, u.version) == (pk("a"), key("2.0.0")) for u in out))
        full = baseline.plan(0, 500, deployments, dict(releases), advisories, fix_by, {})
        self.assertEqual(len(full), 200)

    def test_no_frozen_or_other_day_deployments_and_nothing_without_a_window(self):
        running = {pk("a"): key("1.0.0")}
        releases = {pk("a"): (key("1.0.0"), key("2.0.0"))}
        deployments = {"d": baseline.Deployment(3, (3,), running)}
        advisories = {"A": baseline.Advisory(pk("a"), ((None, key("2.0.0")),), 50, 0, None)}
        self.assertEqual(baseline.plan(0, 5, deployments, releases, advisories, {("d", "A"): 90}, {}), [])
        self.assertEqual(len(baseline.plan(3, 5, deployments, releases, advisories, {("d", "A"): 90}, {})), 1)


if __name__ == "__main__":
    unittest.main()
