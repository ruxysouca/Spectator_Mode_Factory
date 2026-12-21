"""Planner checks: spec §1 rules 3 and 4, and how a target is chosen.

Run from stage-1/:  python -m unittest test_planner
"""
import random
import unittest
from unittest import mock

import planner
from planner import Advisory, Deployment, Upgrade, plan

DAILY = (0, 1, 2, 3, 4, 5, 6)
V1, V2, V3, V4 = (1, 0, 0), (1, 1, 0), (1, 2, 0), (2, 0, 0)


def advisory(*ranges, package="libz", severity=75, likelihood=0, exploited_day=None):
    return Advisory(package, tuple(ranges), severity, likelihood, exploited_day)


def deployment(packages, criticality=3, windows=DAILY):
    return Deployment(criticality, windows, packages)


def inside(version, ranges):
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def open_exposures(deployments, advisories, day=0):
    return {(d, a): day + 30
            for d, dep in deployments.items() for a, adv in advisories.items()
            if adv.package in dep.packages and inside(dep.packages[adv.package], adv.ranges)}


def run(deployments, releases, advisories, *, day=0, slots=10, fix_by=None):
    if fix_by is None:
        fix_by = open_exposures(deployments, advisories)
    return plan(day, slots, deployments, releases, advisories, fix_by)


class Targets(unittest.TestCase):
    def test_closes_with_a_newer_released_version(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V3)},
                  {"A1": advisory((V1, V3))})
        self.assertEqual(got, [Upgrade("d1", "libz", V3)])

    def test_versions_compare_as_numbers(self):
        got = run({"d1": deployment({"libz": (1, 9, 0)})}, {"libz": ((1, 9, 0), (1, 10, 0))},
                  {"A1": advisory((None, (1, 10, 0)))})
        self.assertEqual(got, [Upgrade("d1", "libz", (1, 10, 0))])

    def test_takes_the_newest_of_equal_targets(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2, V3, V4)},
                  {"A1": advisory((None, V2))})
        self.assertEqual(got, [Upgrade("d1", "libz", V4)])

    def test_one_target_closes_every_advisory_it_can(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2, V3)},
                  {"A1": advisory((None, V2)), "A2": advisory((None, V3))})
        self.assertEqual(got, [Upgrade("d1", "libz", V3)])

    def test_avoids_a_version_inside_another_range(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2, V3)},
                  {"A1": advisory((None, V2)), "A2": advisory((V3, None), severity=100)})
        self.assertEqual(got, [Upgrade("d1", "libz", V2)])

    def test_several_ranges_leave_the_gap_usable(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2, V3, V4)},
                  {"A1": advisory((None, V2), (V3, None))})
        self.assertEqual(got, [Upgrade("d1", "libz", V2)])

    def test_overlapping_ranges_count_once(self):
        advisories = {"A1": advisory((None, V3), (V1, V3), severity=100),
                      "A2": advisory((V2, None), severity=100)}
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2, V3)}, advisories)
        self.assertEqual(got, [Upgrade("d1", "libz", V3)])


class RuleThree(unittest.TestCase):
    def test_only_deployments_in_their_window(self):
        deployments = {"d1": deployment({"libz": V1}, windows=(0,)),
                       "d2": deployment({"libz": V1}, windows=(3,))}
        for day, expected in ((0, ["d1"]), (7, ["d1"]), (3, ["d2"]), (4, [])):
            got = run(deployments, {"libz": (V1, V3)}, {"A1": advisory((None, V3))}, day=day)
            self.assertEqual([u.deployment_id for u in got], expected, day)

    def test_no_slots_means_no_upgrades(self):
        self.assertEqual(run({"d1": deployment({"libz": V1})}, {"libz": (V1, V3)},
                             {"A1": advisory((None, V3))}, slots=0), [])

    def test_one_upgrade_per_deployment_and_package(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2, V3)},
                  {"A1": advisory((None, V2)), "A2": advisory((None, V3)),
                   "A3": advisory((None, V3))})
        self.assertEqual(len(got), 1)

    def test_nothing_without_an_exposure(self):
        got = run({"d1": deployment({"libz": V3})}, {"libz": (V1, V3, V4)},
                  {"A1": advisory((None, V3))})
        self.assertEqual(got, [])


class RuleFour(unittest.TestCase):
    def test_nothing_when_no_newer_release_closes(self):
        for releases in ((V1,), (V1, V2)):
            got = run({"d1": deployment({"libz": V1})}, {"libz": releases},
                      {"A1": advisory((None, None))})
            self.assertEqual(got, [], releases)

    def test_older_releases_are_no_remedy(self):
        got = run({"d1": deployment({"libz": V2})}, {"libz": (V1, V2)},
                  {"A1": advisory((V2, None))})
        self.assertEqual(got, [])

    def test_fills_a_slot_even_when_the_upgrade_costs_more_than_it_saves(self):
        advisories = {"A1": advisory((None, V2), severity=1),
                      "A2": advisory((V2, None), severity=100, exploited_day=0)}
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2)}, advisories)
        self.assertEqual(got, [Upgrade("d1", "libz", V2)])

    def test_fills_a_slot_for_a_weightless_exposure(self):
        got = run({"d1": deployment({"libz": V1})}, {"libz": (V1, V2)},
                  {"A1": advisory((None, V2), severity=0)})
        self.assertEqual(got, [Upgrade("d1", "libz", V2)])

    def test_random_fleets_keep_both_rules(self):
        for seed in range(400):
            with self.subTest(seed=seed):
                self._check(random.Random(seed))

    def test_random_fleets_keep_both_rules_past_the_work_limit(self):
        with mock.patch.object(planner, "WORK_LIMIT", 0):
            for seed in range(400):
                with self.subTest(seed=seed):
                    self._check(random.Random(seed))

    def _check(self, rng):
        versions = [(1, minor, 0) for minor in range(rng.randint(2, 8))]
        names = ["a", "b", "c"]
        releases = {name: tuple(sorted(rng.sample(versions, rng.randint(1, len(versions)))))
                    for name in names}
        advisories = {}
        for number in range(rng.randint(0, 10)):
            ranges = []
            for _ in range(rng.randint(1, 3)):
                low, high = sorted(rng.sample(versions, 2))
                ranges.append((rng.choice((low, None)), rng.choice((high, None))))
            advisories[f"A{number}"] = advisory(
                *ranges, package=rng.choice(names), severity=rng.randint(0, 100),
                likelihood=rng.randint(0, 1000), exploited_day=rng.choice((None, 0)))
        deployments = {
            f"d{number}": deployment(
                {name: rng.choice(releases[name]) for name in names if rng.random() < 0.7},
                criticality=rng.randint(1, 5),
                windows=tuple(sorted(rng.sample(range(7), rng.randint(1, 7)))))
            for number in range(rng.randint(1, 8))}
        day, slots = rng.randint(0, 30), rng.randint(0, 8)
        fix_by = {key: rng.randint(0, 60)
                  for key in open_exposures(deployments, advisories)}
        got = plan(day, slots, deployments, releases, advisories, fix_by)

        self.assertLessEqual(len(got), slots)
        pairs = [(u.deployment_id, u.package) for u in got]
        self.assertEqual(len(pairs), len(set(pairs)))
        for upgrade in got:
            dep = deployments[upgrade.deployment_id]
            self.assertIn(day % 7, dep.windows)
            self.assertIn(upgrade.version, releases[upgrade.package])
            self.assertGreater(upgrade.version, dep.packages[upgrade.package])
        if len(got) < slots:
            for deployment_id, advisory_id in fix_by:
                dep, adv = deployments[deployment_id], advisories[advisory_id]
                if day % 7 not in dep.windows or (deployment_id, adv.package) in pairs:
                    continue
                self.assertFalse([v for v in releases[adv.package]
                                  if v > dep.packages[adv.package]
                                  and not inside(v, adv.ranges)])


class Ranking(unittest.TestCase):
    releases = {"libz": (V1, V3)}
    advisories = {"A1": advisory((None, V3))}

    def first(self, deployments, advisories=None, fix_by=None, releases=None):
        return run(deployments, releases or self.releases, advisories or self.advisories,
                   slots=1, fix_by=fix_by)[0].deployment_id

    def test_higher_criticality_first(self):
        self.assertEqual(self.first({"d1": deployment({"libz": V1}, criticality=1),
                                     "d2": deployment({"libz": V1}, criticality=5)}), "d2")

    def test_overdue_first(self):
        deployments = {"d1": deployment({"libz": V1}), "d2": deployment({"libz": V1})}
        self.assertEqual(self.first(deployments, fix_by={("d1", "A1"): 60, ("d2", "A1"): 0}),
                         "d2")

    def test_exploited_first(self):
        advisories = {"A1": advisory((None, V3)),
                      "B1": advisory((None, V3), package="libq", exploited_day=0)}
        deployments = {"d1": deployment({"libz": V1}), "d2": deployment({"libq": V1})}
        self.assertEqual(self.first(deployments, advisories,
                                    releases={"libz": (V1, V3), "libq": (V1, V3)}), "d2")

    def test_the_rarer_window_first(self):
        self.assertEqual(self.first({"d1": deployment({"libz": V1}),
                                     "d2": deployment({"libz": V1}, windows=(0,))}), "d2")

    def test_ties_go_to_the_lower_deployment_id(self):
        self.assertEqual(self.first({"d2": deployment({"libz": V1}),
                                     "d1": deployment({"libz": V1})}), "d1")

    def test_input_order_does_not_change_the_plan(self):
        deployments = {f"d{i}": deployment({"libz": V1}, criticality=1 + i % 3)
                       for i in range(9)}
        fix_by = open_exposures(deployments, self.advisories)
        forward = plan(0, 5, deployments, self.releases, self.advisories, fix_by)
        backward = plan(0, 5, dict(reversed(deployments.items())), self.releases,
                        self.advisories, dict(reversed(fix_by.items())))
        self.assertEqual(forward, backward)


if __name__ == "__main__":
    unittest.main()
