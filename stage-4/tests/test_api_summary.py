"""Incremental summary aggregates (state.py) against a full recompute, plus a dense-shape
timing check. Standard library only.

Run from stage-1:  python -m unittest discover -s tests -p "test_api*.py"
"""
import json
import os
import random
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import service as service_mod  # noqa: E402
from state import State  # noqa: E402
from vers import inside, parse  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def make_reset(deployments=6, teams=3):
    team_ids = [f"t{i}" for i in range(teams)]
    return {
        "teams": [{"team_id": t, "token": f"tok-{t}"} for t in team_ids],
        "deployments": [{"deployment_id": f"d{i:03}", "team_id": team_ids[i % teams],
                         "criticality": 1 + i % 5, "windows": [i % 7]} for i in range(deployments)],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


POOLS = {
    "plain": ["1.0.0", "1.2.0", "1.10.0", "2.0.0"],
    "wren": ["1.0.0", "1.0.0-rc.1", "1.0.0-alpha", "1.0.0+b1", "1.1.0", "2.0.0-1"],
    "heron": ["1.0", "1.0.0", "1.0.post1", "1.0rc1", "2.0", "1!0.1", "1.1.dev0"],
    "crane": ["1.0-1", "1.0", "1.0~rc1-1", "1.1-1", "0:1.1-1", "1.0+dfsg-1"],
}
PACKAGES = [("plain", "pa"), ("wren", "pa"), ("heron", "pa"), ("crane", "pb"), ("plain", "pb")]


def brute_open(state):
    """The open exposure keys derived from scratch from what runs and the advisories."""
    found = set()
    for dep_id, dep in state.deps.items():
        for pk, (_, vt) in dep.pkgs.items():
            for adv in state.advs.values():
                if adv.pk == pk and inside(vt, adv.ranges_t):
                    found.add((dep_id, adv.advisory_id))
    return found


class Consistency(unittest.TestCase):
    def check(self, state):
        self.assertEqual(state.summary(), state.summary_slow())
        self.assertEqual(set(state.exp), brute_open(state))
        self.assertEqual(state.fix_by, {k: e.fix_by for k, e in state.exp.items()})
        for key, exposure in state.exp.items():
            self.assertEqual(exposure.late, state.hw > exposure.fix_by, key)
        rows = state.export_exposures()
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in rows], sorted(state.exp))
        self.assertEqual(sum(r["overdue"] for r in rows), state.summary()["overdue"])
        for eco in POOLS:
            rows_eco, _ = state.exposure_page(None, None, None, 10 ** 6, eco)
            self.assertEqual(rows_eco, [r for r in rows if r["ecosystem"] == eco])

    def run_sequence(self, seed, steps):
        rng = random.Random(seed)
        state = State(make_reset())
        released = {pk: [] for pk in PACKAGES}        # texts released, per package
        day, n_adv = 0, 0
        for _ in range(steps):
            day += rng.choice((0, 0, 0, 1, 1, 2, 5, 40, 200))
            roll = rng.random()
            pk = rng.choice(PACKAGES)
            eco, name = pk
            if roll < 0.25:
                text = rng.choice(POOLS[eco])
                if parse(eco, text) in {parse(eco, t) for t in released[pk]}:
                    continue
                released[pk].append(text)
                state.apply({"t": "release", "ecosystem": eco, "package": name, "version": text,
                             "day": day})
            elif roll < 0.45:
                if not released[pk]:
                    continue
                low = rng.choice([None] + released[pk])
                high = rng.choice([None] + released[pk])
                if low is not None and high is not None and not parse(eco, low) < parse(eco, high):
                    low = None
                n_adv += 1
                state.apply({"t": "advisory", "advisory_id": f"A{n_adv}", "ecosystem": eco,
                             "package": name,
                             "ranges": [{"introduced": low, "fixed": high}],
                             "severity": rng.choice((5, 39, 40, 69, 70, 89, 90, 100)),
                             "likelihood": 100, "day": day})
            elif roll < 0.65:
                dep_id = rng.choice(sorted(state.deps))
                chosen = rng.sample([q for q in PACKAGES if released[q]],
                                    k=rng.randint(0, len([q for q in PACKAGES if released[q]])))
                state.apply({"t": "scan", "deployment_id": dep_id, "day": day,
                             "packages": [[q[0], q[1], rng.choice(released[q])] for q in chosen]})
            elif roll < 0.78:
                open_adv = [a for a, adv in state.advs.items() if adv.exploited_day is None]
                if not open_adv:
                    continue
                state.apply({"t": "exploited", "advisory_id": rng.choice(open_adv), "day": day})
            elif roll < 0.88:
                state.apply({"t": "change", "deployment_id": rng.choice(sorted(state.deps)),
                             "day": day, "criticality": rng.randint(1, 5)})
            elif roll < 0.94:
                if released[pk]:
                    text = rng.choice(released[pk])
                    if parse(eco, text) not in state.yanked.get(pk, ()):
                        state.apply({"t": "yank", "ecosystem": eco, "package": name,
                                     "version": text, "day": day})
            else:
                state.apply({"t": "freeze", "deployment_id": rng.choice(sorted(state.deps)),
                             "from": day + 1, "until": day + 3, "day": day})
            self.check(state)
        return state

    def test_incremental_equals_recompute(self):
        for seed in range(40):
            state = self.run_sequence(seed, 120)
            self.assertGreaterEqual(state.hw, 0)

    def test_replay_rebuilds_the_same_aggregates(self):
        """Replaying an event log (recovery, import) gives the same aggregates."""
        state = State(make_reset())
        log = []
        real_apply = state.apply

        def recording(event):
            log.append(json.loads(json.dumps(event)))
            real_apply(event)
        state.apply = recording
        rng = random.Random(7)
        state.apply({"t": "release", "package": "pa", "version": "1.0.0", "day": 0})
        state.apply({"t": "release", "package": "pa", "version": "1.2.0", "day": 0})
        for n in range(30):
            state.apply({"t": "advisory", "advisory_id": f"A{n}", "package": "pa",
                         "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                         "severity": rng.choice((10, 50, 80, 95)), "likelihood": 1, "day": n})
        for dep_id in sorted(state.deps):
            state.apply({"t": "scan", "deployment_id": dep_id, "day": 31,
                         "packages": [["pa", "1.0.0"]]})      # a stage-1 log: no ecosystem
        for n in range(0, 30, 3):
            state.apply({"t": "exploited", "advisory_id": f"A{n}", "day": 40})
        state.apply({"t": "change", "deployment_id": "d001", "day": 60, "criticality": 5})
        state.apply({"t": "scan", "deployment_id": "d002", "day": 100, "packages": []})
        fresh = State(make_reset())
        for event in log:
            fresh.apply(event)
        self.assertEqual(fresh.summary(), state.summary())
        self.assertEqual(fresh.summary(), fresh.summary_slow())
        self.assertEqual({r["ecosystem"] for r in fresh.export_exposures()}, {"plain"})


class Dense(unittest.TestCase):
    """The shape QA used: 300 deployments x the same 30 packages, 100 releases per package and
    20 advisories per package covering the running versions = 180,000 open exposures."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.svc = service_mod.Service(cls.dir)
        reset = make_reset(300, 20)
        status, _ = cls.svc.handle("POST", "/_test/reset", None, None, json.dumps(reset).encode())
        assert status == 204
        cls.n = 0
        packages = [f"lib{i:03}" for i in range(30)]
        for p in packages:
            for m in range(100):
                cls.post(FEED, "/releases", {"package": p, "version": f"1.{m}.0", "day": 0})
        for d in range(300):
            cls.post(SCANNER, f"/deployments/d{d:03}/scans",
                     {"day": 0, "packages": [{"package": p, "version": "1.50.0"} for p in packages]})
        for k in range(600):
            p = packages[k % 30]
            cls.post(FEED, "/advisories", {
                "advisory_id": f"ADV-{k:04}", "package": p,
                "ranges": [{"introduced": "1.0.0", "fixed": f"1.{60 + k // 30}.0"}],
                "severity": 20 + (k * 7) % 80, "likelihood": 100, "day": 0})
        cls.packages = packages
        assert cls.get(OPS, "/summary")[1]["open_exposures"] == 180000

    @classmethod
    def tearDownClass(cls):
        cls.svc.store.db.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def post(cls, token, path, body, key=None):
        cls.n += 1
        status, data = cls.svc.handle("POST", path, "Bearer " + token, key or f"k{cls.n}",
                                      json.dumps(body).encode())
        return status, json.loads(data) if data else None

    @classmethod
    def get(cls, token, path):
        status, data = cls.svc.handle("GET", path, "Bearer " + token, None, b"")
        return status, json.loads(data)

    def test_every_path_is_fast_with_50_in_flight(self):
        """50 threads, each mixing reads and writes; no response over 1 s, and the summary
        still equals a recompute afterwards."""
        day = [1]
        lock = threading.Lock()
        slowest = {}
        errors = []

        def timed(name, fn):
            started = time.monotonic()
            result = fn()
            slowest[name] = max(slowest.get(name, 0), time.monotonic() - started)
            return result

        def worker(i):
            try:
                for r in range(3):
                    with lock:
                        day[0] += 1
                        today = day[0]
                    timed("summary", lambda: self.get(OPS, "/summary"))
                    timed("exposures_ops", lambda: self.get(OPS, "/exposures?limit=500"))
                    timed("exposures_after", lambda: self.get(
                        OPS, "/exposures?limit=500&after=d150/ADV-0300"))
                    timed("exposures_team", lambda: self.get(f"tok-t{i % 20}", "/exposures?limit=500"))
                    timed("exposures_dep", lambda: self.get(OPS, f"/exposures?deployment_id=d{i:03}"))
                    timed("deployment", lambda: self.get(OPS, f"/deployments/d{i:03}"))
                    timed("advisory", lambda: self.get(OPS, f"/advisories/ADV-{i:04}"))
                    timed("scan", lambda: self.post(
                        SCANNER, f"/deployments/d{(i * 3 + r) % 300:03}/scans",
                        {"day": today, "packages": [
                            {"package": p, "version": f"1.{(i + r) % 100}.0"} for p in self.packages]}))
                    timed("change", lambda: self.post(
                        OPS, f"/deployments/d{i:03}/changes", {"day": today, "criticality": 1 + i % 5}))
                    if i % 10 == 0:
                        timed("exploited", lambda: self.post(
                            FEED, f"/advisories/ADV-{i * 7 + r:04}/exploited", {"day": today}))
            except Exception as err:  # pylint: disable=broad-except
                errors.append(repr(err))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
        started = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        total = time.monotonic() - started
        self.assertEqual(errors, [])
        print(f"\n  dense 50-way mix finished in {total:.2f}s; slowest by path (single request, "
              "in-process, includes lock wait):", {k: round(v, 3) for k, v in sorted(slowest.items())})
        self.assertLess(max(slowest.values()), 1.0, slowest)
        self.assertEqual(self.svc.state.summary(), self.svc.state.summary_slow())


if __name__ == "__main__":
    unittest.main()
