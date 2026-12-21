"""Rules 3 and 4 of §1 checked by brute force on random small worlds, for plans made in every
mode the service has: idle, queued (the request waited out its budget), deadline gone."""
import contextlib
import io
import itertools
import json
import os
import random
import shutil
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import baseline  # noqa: E402
import deps  # noqa: E402
import service as service_mod  # noqa: E402
import vers  # noqa: E402
from test_api import FEED, OPS, RESET, SCANNER  # noqa: E402


def inside(version, ranges):
    return any((lo is None or version >= lo) and (hi is None or version < hi) for lo, hi in ranges)


class Rule4(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.svc = service_mod.Service(self.dir)
        self.saved = service_mod._planner
        self.n = 0
        self.svc.handle("POST", "/_test/reset", None, None, json.dumps(RESET).encode())

    def tearDown(self):
        service_mod._planner = self.saved
        self.svc.store.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, token, path, body):
        self.n += 1
        status, raw = self.svc.handle("POST", path, "Bearer " + token, f"k{self.n}", json.dumps(body).encode())
        self.assertIn(status, (200, 201), raw)

    def world(self, rng, extras=False):
        names = [f"p{i}" for i in range(rng.randint(2, 4))]
        for name in names:
            for m in range(rng.randint(1, 4)):
                wanted = []
                for other in rng.sample(names, rng.randint(0, 2)):
                    if other != name:
                        low = rng.choice([None, "1.0.0", "1.1.0"])
                        high = rng.choice([None, "1.2.0", "1.3.0", "2.0.0"])
                        if low and high and not low < high:
                            continue
                        wanted.append({"package": other, "range": {"introduced": low, "fixed": high}})
                self.call(FEED, "/releases", {"ecosystem": "wren", "package": name, "version": f"1.{m}.0",
                                              "day": 0, "requires": wanted})
        for a in range(rng.randint(1, 4)):
            self.call(FEED, "/advisories", {
                "advisory_id": f"A{a}", "ecosystem": "wren", "package": rng.choice(names),
                "ranges": [{"introduced": None, "fixed": f"1.{rng.randint(1, 3)}.0"}],
                "severity": rng.randint(10, 90), "likelihood": 100, "day": 0})
        for dep in ("d1", "d2", "d3"):
            have = [n for n in names if rng.random() < 0.8]
            known = {n: sorted(self.svc.state.rel_text[("wren", n)]) for n in have
                     if ("wren", n) in self.svc.state.rel_text}
            self.call(SCANNER, f"/deployments/{dep}/scans", {"day": 0, "packages": [
                {"ecosystem": "wren", "package": n, "version": self.svc.state.rel_text[("wren", n)][rng.choice(ks)]}
                for n, ks in known.items()]})
        if extras:      # stage 4: some exposures accepted (some only until day 0..3), some advisories withdrawn
            for dep_id, adv_id in list(self.svc.state.exp):
                if rng.random() < 0.4:
                    self.call(OPS, "/acceptances", {"deployment_id": dep_id, "advisory_id": adv_id,
                                                    "until": rng.randint(0, 3), "day": 0})
            for adv_id in list(self.svc.state.advs):
                if rng.random() < 0.2:
                    self.call(FEED, f"/advisories/{adv_id}/withdrawal", {"day": 0})

    def rule4_holds(self, day, slots, plan) -> bool:
        """Brute force: no set of upgrades of one deployment that rule 3 allows to join the plan,
        within the slots left, closes an exposure the plan leaves open."""
        state = self.svc.state
        tally = self.svc._tally(day, slots, plan)
        chosen, groups, cost = tally
        if cost == slots:
            return True
        for dep_id, dep in state.deps.items():
            if day % 7 not in dep.windows or dep.frozen_on(day):
                continue
            mine = chosen.get(dep_id, {})
            running = {pk: v[1] for pk, v in dep.pkgs.items()}
            free = [pk for pk in running if pk not in mine]
            options = []
            for pk in free:
                keys = [k for k in state.rel_sorted.get(pk, ()) if k > running[pk]
                        and k not in state.yanked.get(pk, ())]
                options.append([None] + keys)
            for combo in itertools.product(*options):
                extra = {pk: k for pk, k in zip(free, combo) if k is not None}
                if not extra:
                    continue
                price = len({(pk, k) for pk, k in extra.items() if pk[0] != "plain" and (pk, k) not in groups}) \
                    + sum(1 for pk in extra if pk[0] == "plain")
                if cost + price > slots:
                    continue
                if not deps.valid(running, {**mine, **extra}, state.req):
                    continue
                for adv_id in state.dep_exp.get(dep_id, ()):
                    if state.accepted_on(dep_id, adv_id, day) is not None:
                        continue                      # rule 4 does not count what is accepted
                    exp = state.exp[(dep_id, adv_id)]
                    pk = (exp.ecosystem, exp.package)
                    if pk in extra and not inside(extra[pk], state.advs[adv_id].ranges_t):
                        return False
        return True

    def test_every_plan_is_valid_and_leaves_no_closing_set_unless_it_is_full(self):
        self.trials(random.Random(3), False)

    def test_accepted_exposures_are_not_counted_and_withdrawn_advisories_are_not_planned(self):
        self.trials(random.Random(4), True)

    def trials(self, rng, extras):
        seen_underfull = 0
        for trial in range(60):
            self.tearDown()
            self.setUp()
            self.world(rng, extras)
            slots = rng.randint(1, 5)
            for mode in ("idle", "queued", "late"):
                for planner in ("empty", "baseline"):
                    service_mod._planner = types.SimpleNamespace(
                        Deployment=baseline.Deployment, Advisory=baseline.Advisory, Upgrade=baseline.Upgrade,
                        plan=(lambda *a: []) if planner == "empty" else baseline.plan)
                    saved = service_mod.PLAN_SECONDS
                    self.svc.arrived = None
                    if mode == "queued":
                        self.svc.arrived = service_mod.time.monotonic() - 5.0
                    elif mode == "late":
                        service_mod.PLAN_SECONDS = -1.0
                    try:
                        with contextlib.redirect_stderr(io.StringIO()):
                            plan = self.svc._make_plan(0, slots)
                    finally:
                        service_mod.PLAN_SECONDS = saved
                        self.svc.arrived = None
                    tally = self.svc._tally(0, slots, plan)
                    self.assertIsNotNone(tally, (trial, mode, planner, plan))
                    for dep_id, changes in tally[0].items():
                        self.assertTrue(deps.valid(self.svc._running(dep_id), changes, self.svc.state.req),
                                        (trial, mode, planner, plan))
                    self.assertTrue(self.rule4_holds(0, slots, plan), (trial, mode, planner, slots, plan))
                    seen_underfull += tally[2] < slots
        self.assertGreater(seen_underfull, 10)          # the proofs, not only full plans, were exercised


if __name__ == "__main__":
    unittest.main()
