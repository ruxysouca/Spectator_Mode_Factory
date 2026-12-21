"""Planner checks: spec §1 rules 3 and 4 with stage-2 slots, and how a target is chosen.

Run from stage-2/:  python -m unittest test_planner
"""
import copy
import random
import unittest
from unittest import mock

import planner
from planner import Advisory, Deployment, Upgrade, plan

DAILY = (0, 1, 2, 3, 4, 5, 6)
V1, V2, V3, V4 = (1, 0, 0), (1, 1, 0), (1, 2, 0), (2, 0, 0)
ZLIB, LIBQ = ("plain", "zlib"), ("plain", "libq")
WREN, HERON, CRANE = ("wren", "libz"), ("heron", "libz"), ("crane", "libz")


def advisory(pk, *ranges, severity=75, likelihood=0, exploited_day=None):
    return Advisory(pk, tuple(ranges), severity, likelihood, exploited_day)


def deployment(packages, criticality=3, windows=DAILY, freezes=()):
    return Deployment(criticality, windows, packages, freezes)


def up(deployment_id, pk, version):
    return Upgrade(deployment_id, *pk, version)


def inside(version, ranges):
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def open_exposures(deployments, advisories, due=30):
    return {(d, a): due
            for d, dep in deployments.items() for a, adv in advisories.items()
            if adv.pkg in dep.packages and inside(dep.packages[adv.pkg], adv.ranges)}


def run(deployments, releases, advisories, *, day=0, slots=10, fix_by=None):
    if fix_by is None:
        fix_by = open_exposures(deployments, advisories)
    return plan(day, slots, deployments, releases, advisories, fix_by)


def by_deployment(upgrades):
    return sorted(upgrades, key=lambda u: (u.deployment_id, u.ecosystem, u.package))


def eligible(dep, day):
    return day % 7 in dep.windows and not any(a <= day <= b for a, b in dep.freezes)


def slots_taken(upgrades):
    """One for each plain upgrade, one for each release of another ecosystem (stage 2)."""
    plain = sum(u.ecosystem == "plain" for u in upgrades)
    return plain + len({(u.ecosystem, u.package, u.version)
                        for u in upgrades if u.ecosystem != "plain"})


class Targets(unittest.TestCase):
    def test_closes_with_a_newer_released_version(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V3)},
                  {"A1": advisory(ZLIB, (V1, V3))})
        self.assertEqual(got, [up("d1", ZLIB, V3)])

    def test_takes_the_newest_of_equal_targets(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2, V3, V4)},
                  {"A1": advisory(ZLIB, (None, V2))})
        self.assertEqual(got, [up("d1", ZLIB, V4)])

    def test_one_target_closes_every_advisory_it_can(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2, V3)},
                  {"A1": advisory(ZLIB, (None, V2)), "A2": advisory(ZLIB, (None, V3))})
        self.assertEqual(got, [up("d1", ZLIB, V3)])

    def test_avoids_a_version_inside_another_range(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2, V3)},
                  {"A1": advisory(ZLIB, (None, V2)),
                   "A2": advisory(ZLIB, (V3, None), severity=100)})
        self.assertEqual(got, [up("d1", ZLIB, V2)])

    def test_several_ranges_leave_the_gap_usable(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2, V3, V4)},
                  {"A1": advisory(ZLIB, (None, V2), (V3, None))})
        self.assertEqual(got, [up("d1", ZLIB, V2)])

    def test_overlapping_ranges_count_once(self):
        advisories = {"A1": advisory(ZLIB, (None, V3), (V1, V3), severity=100),
                      "A2": advisory(ZLIB, (V2, None), severity=100)}
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2, V3)}, advisories)
        self.assertEqual(got, [up("d1", ZLIB, V3)])

    def test_the_same_name_in_two_ecosystems_is_two_packages(self):
        got = run({"d1": deployment({WREN: V1, HERON: V1})},
                  {WREN: (V1, V2), HERON: (V1, V3)},
                  {"A1": advisory(WREN, (None, V2)), "A2": advisory(HERON, (None, V3))})
        self.assertEqual(by_deployment(got), [up("d1", HERON, V3), up("d1", WREN, V2)])


class Slots(unittest.TestCase):
    def fleet(self, pk, count=3):
        return {f"d{i}": deployment({pk: V1}) for i in range(1, count + 1)}

    def test_each_plain_upgrade_takes_a_slot(self):
        got = run(self.fleet(ZLIB), {ZLIB: (V1, V2)}, {"A1": advisory(ZLIB, (None, V2))},
                  slots=2)
        self.assertEqual(len(got), 2)

    def test_one_release_of_another_ecosystem_is_one_slot_for_all(self):
        for pk in (WREN, HERON, CRANE):
            got = run(self.fleet(pk), {pk: (V1, V2)}, {"A1": advisory(pk, (None, V2))}, slots=1)
            self.assertEqual(by_deployment(got), [up(d, pk, V2) for d in ("d1", "d2", "d3")], pk)

    def test_two_releases_are_two_slots(self):
        deployments = {"d1": deployment({WREN: V1}), "d2": deployment({HERON: V1})}
        advisories = {"A1": advisory(WREN, (None, V2)), "A2": advisory(HERON, (None, V2))}
        releases = {WREN: (V1, V2), HERON: (V1, V2)}
        self.assertEqual(len(run(deployments, releases, advisories, slots=1)), 1)
        self.assertEqual(len(run(deployments, releases, advisories, slots=2)), 2)

    def test_a_widely_shared_release_beats_a_single_heavier_upgrade(self):
        deployments = self.fleet(WREN, 5)
        deployments["p1"] = deployment({ZLIB: V1}, criticality=5)
        advisories = {"A1": advisory(WREN, (None, V2), severity=50),
                      "A2": advisory(ZLIB, (None, V2), severity=90)}
        got = run(deployments, {WREN: (V1, V2), ZLIB: (V1, V2)}, advisories, slots=1)
        self.assertEqual({u.ecosystem for u in got}, {"wren"})
        self.assertEqual(len(got), 5)

    def test_a_much_heavier_single_upgrade_beats_a_thin_shared_one(self):
        deployments = {"d1": deployment({WREN: V1}, criticality=1),
                       "p1": deployment({ZLIB: V1}, criticality=5)}
        advisories = {"A1": advisory(WREN, (None, V2), severity=10),
                      "A2": advisory(ZLIB, (None, V2), severity=100, exploited_day=0)}
        got = run(deployments, {WREN: (V1, V2), ZLIB: (V1, V2)}, advisories, slots=1)
        self.assertEqual(got, [up("p1", ZLIB, V2)])

    def test_a_paid_release_takes_everyone_it_helps(self):
        # d2 would rather have V4, which closes both; with one slot it rides on the others' V2.
        deployments = {"d1": deployment({WREN: V1}), "d3": deployment({WREN: V1}),
                       "d4": deployment({WREN: V1}), "d2": deployment({WREN: (1, 0, 5)})}
        advisories = {"A1": advisory(WREN, (None, V2), severity=80),
                      "A2": advisory(WREN, (V1, (1, 0, 9)), (V4, None), severity=1)}
        releases = {WREN: (V1, (1, 0, 5), V2)}
        got = run(deployments, releases, advisories, slots=1)
        self.assertEqual(by_deployment(got),
                         [up(d, WREN, V2) for d in ("d1", "d2", "d3", "d4")])

    def test_a_release_everyone_left_gives_its_slot_back(self):
        # (2,0) is the best first buy for the two wren deployments together; then each gains
        # from a release of its own, which empties (2,0) and leaves its slot for zlib.
        a, b, t1, t2, t3 = (1, 0), (1, 5), (2, 0), (3, 0), (4, 0)
        running_a, running_b = (a, (1, 1)), (b, (1, 6))
        advisories = {
            "Xa": advisory(WREN, running_a, severity=100),
            "Wa": advisory(WREN, running_a, (t3, (5, 0)), severity=60),
            "Ya": advisory(WREN, running_a, (t1, t2), severity=20),
            "Xb": advisory(WREN, running_b, severity=100),
            "Wb": advisory(WREN, running_b, (t2, t3), severity=60),
            "Yb": advisory(WREN, running_b, (t1, t2), severity=20),
            "Z": advisory(ZLIB, (None, V2), severity=1),
        }
        deployments = {"d1": deployment({WREN: a}), "d2": deployment({WREN: b}),
                       "p1": deployment({ZLIB: V1})}
        got = run(deployments, {WREN: (t1, t2, t3), ZLIB: (V1, V2)}, advisories, slots=3,
                  fix_by=open_exposures(deployments, advisories, due=-1))
        self.assertEqual(by_deployment(got),
                         [up("d1", WREN, t2), up("d2", WREN, t3), up("p1", ZLIB, V2)])

    def test_never_more_than_the_slots_when_releases_differ(self):
        deployments = {"d1": deployment({WREN: V1}), "d2": deployment({WREN: V3})}
        advisories = {"A1": advisory(WREN, (V1, V2)), "A2": advisory(WREN, (V3, V4))}
        got = run(deployments, {WREN: (V1, V2, V3, V4)}, advisories, slots=1)
        self.assertEqual(slots_taken(got), 1)


class RideAlong(unittest.TestCase):
    releases = {WREN: (V1, V2, V3)}
    advisories = {"A1": advisory(WREN, (None, V2))}

    def test_an_unexposed_deployment_joins_a_paid_clean_release(self):
        deployments = {"d1": deployment({WREN: V1}), "d2": deployment({WREN: V2})}
        got = run(deployments, self.releases, self.advisories, slots=1)
        self.assertEqual(by_deployment(got), [up("d1", WREN, V3), up("d2", WREN, V3)])
        self.assertEqual(slots_taken(got), 1)

    def test_not_onto_a_release_some_advisory_covers(self):
        advisories = {"A1": advisory(WREN, (None, V2)), "A2": advisory(WREN, (V3, None))}
        deployments = {"d1": deployment({WREN: V1}), "d2": deployment({WREN: (1, 1, 5)})}
        got = run(deployments, self.releases, advisories)
        self.assertEqual(got, [up("d1", WREN, V2)])

    def test_not_outside_its_window_or_while_frozen_or_backwards(self):
        deployments = {"d1": deployment({WREN: V1}),
                       "d2": deployment({WREN: V2}, windows=(3,)),
                       "d3": deployment({WREN: V2}, freezes=((0, 0),)),
                       "d4": deployment({WREN: V4})}
        got = run(deployments, self.releases, self.advisories)
        self.assertEqual(got, [up("d1", WREN, V3)])

    def test_nothing_rides_without_a_paid_release(self):
        got = run({"d2": deployment({WREN: V2})}, self.releases, self.advisories)
        self.assertEqual(got, [])


class RuleThree(unittest.TestCase):
    releases = {ZLIB: (V1, V3)}
    advisories = {"A1": advisory(ZLIB, (None, V3))}

    def test_only_deployments_in_their_window(self):
        deployments = {"d1": deployment({ZLIB: V1}, windows=(0,)),
                       "d2": deployment({ZLIB: V1}, windows=(3,))}
        for day, expected in ((0, ["d1"]), (7, ["d1"]), (3, ["d2"]), (4, [])):
            got = run(deployments, self.releases, self.advisories, day=day)
            self.assertEqual([u.deployment_id for u in got], expected, day)

    def test_frozen_days_include_both_ends(self):
        deployments = {"d1": deployment({ZLIB: V1}, freezes=((3, 5), (9, 9)))}
        for day in range(12):
            got = run(deployments, self.releases, self.advisories, day=day)
            self.assertEqual(not got, day in (3, 4, 5, 9), day)

    def test_no_slots_means_no_upgrades(self):
        self.assertEqual(run({"d1": deployment({ZLIB: V1})}, self.releases, self.advisories,
                             slots=0), [])

    def test_one_upgrade_per_deployment_and_package(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2, V3)},
                  {"A1": advisory(ZLIB, (None, V2)), "A2": advisory(ZLIB, (None, V3)),
                   "A3": advisory(ZLIB, (None, V3))})
        self.assertEqual(len(got), 1)


class RuleFour(unittest.TestCase):
    def test_nothing_when_no_newer_release_closes(self):
        for releases in ((V1,), (V1, V2)):
            got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: releases},
                      {"A1": advisory(ZLIB, (None, None))})
            self.assertEqual(got, [], releases)

    def test_a_package_without_releases_is_left_alone(self):
        got = run({"d1": deployment({WREN: V1})}, {}, {"A1": advisory(WREN, (None, V2))})
        self.assertEqual(got, [])

    def test_older_releases_are_no_remedy(self):
        got = run({"d1": deployment({ZLIB: V2})}, {ZLIB: (V1, V2)},
                  {"A1": advisory(ZLIB, (V2, None))})
        self.assertEqual(got, [])

    def test_fills_a_slot_even_when_the_upgrade_costs_more_than_it_saves(self):
        for pk in (ZLIB, WREN):
            advisories = {"A1": advisory(pk, (None, V2), severity=1),
                          "A2": advisory(pk, (V2, None), severity=100, exploited_day=0)}
            got = run({"d1": deployment({pk: V1})}, {pk: (V1, V2)}, advisories)
            self.assertEqual(got, [up("d1", pk, V2)], pk)

    def test_fills_a_slot_for_a_weightless_exposure(self):
        for pk in (ZLIB, WREN):
            got = run({"d1": deployment({pk: V1})}, {pk: (V1, V2)},
                      {"A1": advisory(pk, (None, V2), severity=0)})
            self.assertEqual(got, [up("d1", pk, V2)], pk)


class RandomFleets(unittest.TestCase):
    """Every plan is checked from the rules alone, over fleets small enough to overlap a lot."""

    def test_keep_both_rules(self):
        self._many(1500)

    def test_keep_both_rules_past_the_work_limit(self):
        for limit in (0, 7, 40):
            with mock.patch.object(planner, "WORK_LIMIT", limit):
                self._many(400)

    def _many(self, count):
        for seed in range(count):
            with self.subTest(seed=seed, limit=planner.WORK_LIMIT):
                self._check(random.Random(seed))

    def _check(self, rng):
        versions = [(1, minor, 0) for minor in range(rng.randint(2, 8))]
        names = [ZLIB, LIBQ, WREN, HERON, CRANE]
        releases = {pk: tuple(sorted(rng.sample(versions, rng.randint(1, len(versions)))))
                    for pk in names if rng.random() < 0.95}
        advisories = {}
        for number in range(rng.randint(0, 14)):
            ranges = []
            for _ in range(rng.randint(1, 3)):
                low, high = sorted(rng.sample(versions, 2))
                ranges.append((rng.choice((low, None)), rng.choice((high, None))))
            advisories[f"A{number}"] = advisory(
                rng.choice(names), *ranges, severity=rng.randint(0, 100),
                likelihood=rng.randint(0, 1000), exploited_day=rng.choice((None, 0)))
        day, slots = rng.randint(0, 30), rng.randint(0, 8)
        deployments = {}
        for number in range(rng.randint(1, 10)):
            freezes = []
            if rng.random() < 0.2:
                start = day + rng.randint(-3, 2)
                freezes.append((start, start + rng.randint(0, 3)))
            # A running version may itself have been yanked, so it need not be among the releases.
            deployments[f"d{number}"] = deployment(
                {pk: rng.choice(versions) for pk in names if rng.random() < 0.6},
                criticality=rng.randint(1, 5),
                windows=tuple(sorted(rng.sample(range(7), rng.randint(1, 7)))),
                freezes=tuple(freezes))
        fix_by = {key: rng.randint(0, 60) for key in open_exposures(deployments, advisories)}
        given = copy.deepcopy((deployments, releases, advisories, fix_by))

        got = plan(day, slots, deployments, releases, advisories, fix_by)

        self.assertEqual((deployments, releases, advisories, fix_by), given)
        self.assertLessEqual(slots_taken(got), slots)
        pairs = [(u.deployment_id, (u.ecosystem, u.package)) for u in got]
        self.assertEqual(len(pairs), len(set(pairs)))
        for upgrade, (deployment_id, pk) in zip(got, pairs):
            dep = deployments[deployment_id]
            self.assertTrue(eligible(dep, day))
            self.assertIn(upgrade.version, releases[pk])
            self.assertGreater(upgrade.version, dep.packages[pk])
        if slots_taken(got) < slots:
            for deployment_id, advisory_id in fix_by:
                dep, adv = deployments[deployment_id], advisories[advisory_id]
                if not eligible(dep, day) or (deployment_id, adv.pkg) in pairs:
                    continue
                self.assertFalse([v for v in releases.get(adv.pkg, ())
                                  if v > dep.packages[adv.pkg] and not inside(v, adv.ranges)])


class Ranking(unittest.TestCase):
    releases = {ZLIB: (V1, V3), LIBQ: (V1, V3)}
    advisories = {"A1": advisory(ZLIB, (None, V3))}

    def first(self, deployments, advisories=None, fix_by=None):
        return run(deployments, self.releases, advisories or self.advisories,
                   slots=1, fix_by=fix_by)[0].deployment_id

    def test_higher_criticality_first(self):
        self.assertEqual(self.first({"d1": deployment({ZLIB: V1}, criticality=1),
                                     "d2": deployment({ZLIB: V1}, criticality=5)}), "d2")

    def test_overdue_first(self):
        deployments = {"d1": deployment({ZLIB: V1}), "d2": deployment({ZLIB: V1})}
        self.assertEqual(self.first(deployments, fix_by={("d1", "A1"): 60, ("d2", "A1"): 0}),
                         "d2")

    def test_exploited_first(self):
        advisories = {"A1": advisory(ZLIB, (None, V3)),
                      "B1": advisory(LIBQ, (None, V3), exploited_day=0)}
        deployments = {"d1": deployment({ZLIB: V1}), "d2": deployment({LIBQ: V1})}
        self.assertEqual(self.first(deployments, advisories), "d2")

    def test_the_rarer_window_first(self):
        self.assertEqual(self.first({"d1": deployment({ZLIB: V1}),
                                     "d2": deployment({ZLIB: V1}, windows=(0,))}), "d2")

    def test_ties_go_to_the_lower_deployment_id(self):
        self.assertEqual(self.first({"d2": deployment({ZLIB: V1}),
                                     "d1": deployment({ZLIB: V1})}), "d1")

    def test_input_order_does_not_change_the_plan(self):
        deployments = {f"d{i}": deployment({ZLIB: V1, WREN: V1, HERON: V1},
                                           criticality=1 + i % 3) for i in range(9)}
        releases = {ZLIB: (V1, V3), WREN: (V1, V2, V3), HERON: (V1, V2)}
        advisories = {"A1": advisory(ZLIB, (None, V3)), "A2": advisory(WREN, (None, V2)),
                      "A3": advisory(WREN, (V3, None)), "A4": advisory(HERON, (None, V2))}
        fix_by = open_exposures(deployments, advisories)

        def backwards(mapping):
            return dict(reversed(mapping.items()))

        forward = plan(0, 5, deployments, releases, advisories, fix_by)
        backward = plan(0, 5, backwards(deployments), backwards(releases),
                        backwards(advisories), backwards(fix_by))
        self.assertEqual(forward, backward)

    def test_declares_the_interface_the_service_checks(self):
        self.assertEqual(planner.INTERFACE, 2)


if __name__ == "__main__":
    unittest.main()
