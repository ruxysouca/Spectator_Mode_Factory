"""Planner checks: rules 3 and 4 (stage-3 wording, stage-2 slots), and how targets are chosen.

Run from stage-4/:  python -m unittest test_planner
"""
import copy
import itertools
import os
import random
import subprocess
import sys
import time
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


def deployment(packages, criticality=3, windows=DAILY):
    return Deployment(criticality, windows, packages)


def up(deployment_id, pk, version):
    return Upgrade(deployment_id, pk, version)


def inside(version, ranges):
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def open_exposures(deployments, advisories, due=30):
    return {(d, a): due
            for d, dep in deployments.items() for a, adv in advisories.items()
            if adv.package in dep.packages and inside(dep.packages[adv.package], adv.ranges)}


def run(deployments, releases, advisories, *, day=0, slots=10, fix_by=None, requires=None):
    if fix_by is None:
        fix_by = open_exposures(deployments, advisories)
    return plan(day, slots, deployments, releases, advisories, fix_by, requires or {})


def need(pk, introduced=None, fixed=None):
    return (pk, introduced, fixed)


def holds_after(running, changes, requires):
    """Rule 3 from the spec's words: with all of `changes` made, every requirement of an
    upgraded package and every requirement on an upgraded package holds."""
    after = {**running, **changes}
    for package, version in after.items():
        for required, low, high in requires.get((package, version), ()):
            if package not in changes and required not in changes:
                continue
            found = after.get(required)
            if found is None or not inside(found, ((low, high),)):
                return False
    return True


def closing_set(running, open_on, releases, advisories, requires, chosen, paid, free):
    """Rule 4 by trying everything: some upgrades of one deployment, beside the `chosen`
    ones, that rule 3 allows, that take at most `free` new slots and close an exposure."""
    names = sorted(package for package in running if package not in chosen)
    options = [[None] + [v for v in releases.get(package, ()) if v > running[package]]
               for package in names]
    for picked in itertools.product(*options):
        added = {package: v for package, v in zip(names, picked) if v is not None}
        cost = sum(package[0] == "plain" or (package, v) not in paid
                   for package, v in added.items())
        if cost > free:
            continue
        if not any(package in added and not inside(added[package], advisories[a].ranges)
                   for a, package in open_on):
            continue
        if holds_after(running, {**chosen, **added}, requires):
            return added
    return None


def by_deployment(upgrades):
    return sorted(upgrades, key=lambda u: (u.deployment_id, u.package))


def slots_taken(upgrades):
    """One for each plain upgrade, one for each release of another ecosystem (stage 2)."""
    plain = sum(u.package[0] == "plain" for u in upgrades)
    return plain + len({(u.package, u.version) for u in upgrades if u.package[0] != "plain"})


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
        self.assertEqual({u.package for u in got}, {WREN})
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


class Accepted(unittest.TestCase):
    """Spec stage 4, "Accepted risk": the caller leaves an accepted pair out of `fix_by`, so a
    move that keeps inside its ranges opens nothing new."""

    def test_a_target_still_inside_an_accepted_range_is_worth_taking(self):
        deployments = {"d1": deployment({ZLIB: V1}), "d2": deployment({LIBQ: V1})}
        advisories = {"A1": advisory(ZLIB, (None, V2), severity=80),
                      "B": advisory(ZLIB, (None, V4), severity=100),
                      "C": advisory(LIBQ, (None, V2), severity=10)}
        got = run(deployments, {ZLIB: (V1, V2), LIBQ: (V1, V2)}, advisories, slots=1,
                  fix_by={("d1", "A1"): 30, ("d2", "C"): 30})
        self.assertEqual(got, [up("d1", ZLIB, V2)])

    def test_so_is_a_set_that_moves_a_package_whose_risk_is_accepted(self):
        deployments = {"d1": deployment({ZLIB: V1, LIBQ: V1}),
                       "d2": deployment({("plain", "tool"): V1})}
        advisories = {"A1": advisory(ZLIB, (None, V2), severity=90),
                      "B": advisory(LIBQ, (None, V4), severity=100),
                      "C": advisory(("plain", "tool"), (None, V2), severity=10)}
        releases = {ZLIB: (V1, V2), LIBQ: (V1, V2), ("plain", "tool"): (V1, V2)}
        requires = {(ZLIB, V2): (need(LIBQ, V2),)}
        got = run(deployments, releases, advisories, slots=2, requires=requires,
                  fix_by={("d1", "A1"): 30, ("d2", "C"): 30})
        self.assertEqual(by_deployment(got), [up("d1", LIBQ, V2), up("d1", ZLIB, V2)])

    def test_an_accepted_pair_alone_asks_for_no_upgrade(self):
        got = run({"d1": deployment({ZLIB: V1})}, {ZLIB: (V1, V2)},
                  {"A1": advisory(ZLIB, (None, V2))}, fix_by={})
        self.assertEqual(got, [])


class Unreported(unittest.TestCase):
    """A team that has not carried out what was last planned for a deployment ranks lower."""

    class Releases(dict):
        unreported = frozenset({"d1"})

    deployments = {"d1": deployment({ZLIB: V1}, criticality=5),
                   "d2": deployment({ZLIB: V1}, criticality=2)}
    advisories = {"A1": advisory(ZLIB, (None, V2))}

    def test_gives_its_slot_to_another(self):
        releases = {ZLIB: (V1, V2)}
        self.assertEqual(run(self.deployments, releases, self.advisories, slots=1),
                         [up("d1", ZLIB, V2)])
        self.assertEqual(run(self.deployments, self.Releases(releases), self.advisories, slots=1),
                         [up("d2", ZLIB, V2)])

    def test_still_takes_a_slot_that_would_stay_free(self):
        got = run(self.deployments, self.Releases({ZLIB: (V1, V2)}), self.advisories, slots=2)
        self.assertEqual(by_deployment(got), [up("d1", ZLIB, V2), up("d2", ZLIB, V2)])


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

    def test_not_outside_its_window_or_backwards(self):
        deployments = {"d1": deployment({WREN: V1}),
                       "d2": deployment({WREN: V2}, windows=(3,)),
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
            # A running version may itself have been yanked, so it need not be among the releases.
            deployments[f"d{number}"] = deployment(
                {pk: rng.choice(versions) for pk in names if rng.random() < 0.6},
                criticality=rng.randint(1, 5),
                windows=tuple(sorted(rng.sample(range(7), rng.randint(1, 7)))))
        fix_by = {key: rng.randint(0, 60) for key in open_exposures(deployments, advisories)}
        given = copy.deepcopy((deployments, releases, advisories, fix_by))

        got = plan(day, slots, deployments, releases, advisories, fix_by, {})

        self.assertEqual((deployments, releases, advisories, fix_by), given)
        self.assertLessEqual(slots_taken(got), slots)
        pairs = [(u.deployment_id, u.package) for u in got]
        self.assertEqual(len(pairs), len(set(pairs)))
        for upgrade, (deployment_id, pk) in zip(got, pairs):
            dep = deployments[deployment_id]
            self.assertIn(day % 7, dep.windows)
            self.assertIn(upgrade.version, releases[pk])
            self.assertGreater(upgrade.version, dep.packages[pk])
        if slots_taken(got) < slots:
            for deployment_id, advisory_id in fix_by:
                dep, adv = deployments[deployment_id], advisories[advisory_id]
                if day % 7 not in dep.windows or (deployment_id, adv.package) in pairs:
                    continue
                self.assertFalse([v for v in releases.get(adv.package, ())
                                  if v > dep.packages[adv.package] and not inside(v, adv.ranges)])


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


API, LIBZ, WORKER = ("plain", "api"), ("plain", "libz"), ("plain", "worker")
N1, N2, N3 = (1, 0), (2, 0), (3, 0)


class Requirements(unittest.TestCase):
    """api needs libz below 2.0 until api 2.0, which needs libz 2.0 or newer."""

    releases = {API: (N1, N2), LIBZ: (N1, N2)}
    requires = {(API, N1): (need(LIBZ, N1, N2),), (API, N2): (need(LIBZ, N2),)}
    advisories = {"A1": advisory(LIBZ, (None, N2))}

    def fleet(self, api=N1, libz=N1):
        return {"d1": deployment({API: api, LIBZ: libz})}

    def test_upgrades_that_have_to_go_together_are_chosen_together(self):
        got = run(self.fleet(), self.releases, self.advisories, requires=self.requires, slots=2)
        self.assertEqual(by_deployment(got), [up("d1", API, N2), up("d1", LIBZ, N2)])

    def test_a_set_that_does_not_fit_is_not_started(self):
        got = run(self.fleet(), self.releases, self.advisories, requires=self.requires, slots=1)
        self.assertEqual(got, [])

    def test_a_requirement_of_a_yanked_running_version_still_holds(self):
        # api 1.0 is no longer offered, yet it runs and needs libz below 2.0.
        releases = {API: (), LIBZ: (N1, N2)}
        self.assertEqual(run(self.fleet(), releases, self.advisories, requires=self.requires), [])

    def test_a_requirement_of_a_package_not_run_rules_a_release_out(self):
        requires = {(LIBZ, N3): (need(WORKER, N1),)}
        got = run({"d1": deployment({LIBZ: N1})}, {LIBZ: (N1, N2, N3)}, self.advisories,
                  requires=requires)
        self.assertEqual(got, [up("d1", LIBZ, N2)])

    def test_packages_that_need_each_other_move_together(self):
        requires = {(API, v): (need(LIBZ, v, (v[0] + 1, 0)),) for v in (N1, N2)}
        requires.update({(LIBZ, v): (need(API, v, (v[0] + 1, 0)),) for v in (N1, N2)})
        got = run(self.fleet(), self.releases, self.advisories, requires=requires, slots=2)
        self.assertEqual(by_deployment(got), [up("d1", API, N2), up("d1", LIBZ, N2)])

    def test_a_chain_of_requirements_is_followed(self):
        releases = {API: (N1, N2), LIBZ: (N1, N2), WORKER: (N1, N2)}
        requires = dict(self.requires)
        requires[WORKER, N1] = (need(API, N1, N2),)
        requires[WORKER, N2] = (need(API, N2),)
        got = run({"d1": deployment({API: N1, LIBZ: N1, WORKER: N1})}, releases,
                  self.advisories, requires=requires, slots=3)
        self.assertEqual(by_deployment(got),
                         [up("d1", API, N2), up("d1", LIBZ, N2), up("d1", WORKER, N2)])

    def test_the_cheaper_way_round_a_requirement_is_taken(self):
        # libz 2.0 closes the exposure but drags api along; libz 1.5 closes it alone.
        releases = {API: (N1, N2), LIBZ: (N1, (1, 5), N2)}
        got = run(self.fleet(), releases, {"A1": advisory(LIBZ, (None, (1, 5)))},
                  requires=self.requires, slots=1)
        self.assertEqual(got, [up("d1", LIBZ, (1, 5))])

    def test_a_shared_release_paid_for_one_deployment_frees_it_for_another(self):
        api, libz = ("wren", "api"), ("wren", "libz")
        requires = {(api, N1): (need(libz, N1, N2),), (api, N2): (need(libz, N2),)}
        deployments = {f"d{i}": deployment({api: N1, libz: N1}) for i in range(1, 6)}
        got = run(deployments, {api: (N1, N2), libz: (N1, N2)}, {"A1": advisory(libz, (None, N2))},
                  requires=requires, slots=2)
        self.assertEqual(len(got), 10)
        self.assertEqual(slots_taken(got), 2)

    def test_two_entries_on_one_package_must_both_hold(self):
        requires = {(API, N2): (need(LIBZ, N2), need(LIBZ, None, N3)),
                    (API, N1): (need(LIBZ, N1),)}
        advisories = {"A1": advisory(API, (None, N2))}
        for libz, expected in (((N1, N2), [up("d1", API, N2), up("d1", LIBZ, N2)]),
                               ((N1, N3), [])):
            got = run(self.fleet(), {API: (N1, N2), LIBZ: libz}, advisories, requires=requires)
            self.assertEqual(by_deployment(got), expected, libz)

    def test_an_unexposed_deployment_only_rides_where_requirements_allow(self):
        api, libz = ("wren", "api"), ("wren", "libz")
        requires = {(api, N1): (need(libz, N1, N2),)}
        deployments = {"d1": deployment({libz: N1}), "d2": deployment({libz: (1, 5), api: N1}),
                       "d3": deployment({libz: (1, 5)})}
        got = run(deployments, {libz: (N1, (1, 5), N2)}, {"A1": advisory(libz, (None, (1, 5)))},
                  requires=requires)
        self.assertEqual(by_deployment(got), [up("d1", libz, N2), up("d3", libz, N2)])


class RandomRequirements(unittest.TestCase):
    """Random fleets with requirements among their packages; rule 4 is checked by trying every
    set of upgrades of every deployment."""

    def test_keep_every_rule(self):
        self._many(3000)

    def test_keep_every_rule_when_the_ranking_search_is_cut_short(self):
        for name, value in (("PLAN_NODES", 0), ("PLAN_ARCS", 0), ("RANK_NODES", 1),
                            ("RANK_TARGETS", 0), ("WORK_LIMIT", 0)):
            with mock.patch.object(planner, name, value):
                self._many(500, name)

    def test_keep_every_rule_where_requirements_are_tangled(self):
        # The listed seeds once combined two sets of upgrades that rule 3 allows only apart.
        self._many(1500, fleet=random_tangled_fleet)
        for seed in (19064, 19529, 26498):
            with self.subTest(seed=seed):
                self._check(random.Random(seed), random_tangled_fleet)

    def _many(self, count, limit=None, fleet=None):
        for seed in range(count):
            with self.subTest(seed=seed, limit=limit):
                self._check(random.Random(seed), fleet or random_dependent_fleet)

    def _check(self, rng, fleet, offered=None):
        given = fleet(rng)
        day, slots, deployments, releases, advisories, fix_by, requires = copy.deepcopy(given)
        if offered:
            releases = offered(releases, requires)

        got = plan(day, slots, deployments, releases, advisories, fix_by, requires)

        self.assertEqual((deployments, releases, advisories, fix_by, requires), given[2:])
        self.assertLessEqual(slots_taken(got), slots)
        chosen = {}
        for upgrade in got:
            dep = deployments[upgrade.deployment_id]
            moves = chosen.setdefault(upgrade.deployment_id, {})
            self.assertNotIn(upgrade.package, moves)
            moves[upgrade.package] = upgrade.version
            self.assertIn(day % 7, dep.windows)
            self.assertIn(upgrade.version, releases[upgrade.package])
            self.assertGreater(upgrade.version, dep.packages[upgrade.package])
        for deployment_id, moves in chosen.items():
            self.assertTrue(holds_after(deployments[deployment_id].packages, moves, requires),
                            (deployment_id, moves))
        free = slots - slots_taken(got)
        if not free:
            return
        paid = {(u.package, u.version) for u in got if u.package[0] != "plain"}
        for deployment_id, dep in deployments.items():
            if day % 7 not in dep.windows:
                continue
            moves = chosen.get(deployment_id, {})
            open_on = [(a, advisories[a].package) for d, a in fix_by
                       if d == deployment_id and advisories[a].package not in moves]
            if open_on:
                self.assertIsNone(closing_set(dep.packages, open_on, releases, advisories,
                                              requires, moves, paid, free),
                                  (deployment_id, moves, free))


class TriesEverything:
    """Stands in for the service's deps module: `bundle` by trying every set."""

    class SearchLimit(RuntimeError):
        pass

    class Shared(dict):
        deadline = None

        def __init__(self, releases, requires):
            super().__init__(releases)

        def expired(self):
            return False

    @staticmethod
    def bundle(running, chosen, package, targets, releases, requires, paid, remaining):
        others = sorted(set(running) - set(chosen) - {package})
        options = [[None] + [v for v in releases.get(other, ()) if v > running[other]]
                   for other in others]
        for target, picked in itertools.product(targets, itertools.product(*options)):
            added = {other: v for other, v in zip(others, picked) if v is not None}
            added[package] = target
            cost = sum(moved[0] == "plain" or (moved, v) not in paid for moved, v in added.items())
            if cost <= remaining and holds_after(running, {**chosen, **added}, requires):
                return added
        return None


class SharedProofs(RandomRequirements):
    """The same random fleets with the planner's own searches switched off, so that only the
    rule-4 questions it puts to `deps.bundle` can fill the slots."""

    def test_keep_every_rule(self):
        self._asked(TriesEverything)

    def test_keep_every_rule_where_requirements_are_tangled(self):
        if planner.deps is None:
            self.skipTest("deps.py comes with the service")
        self._asked(planner.deps)

    test_keep_every_rule_when_the_ranking_search_is_cut_short = None

    def _asked(self, deps):
        with mock.patch.object(planner, "deps", deps), \
                mock.patch.object(planner, "PLAN_NODES", 0), \
                mock.patch.object(planner, "FILL_NODES", 0):
            for seed in range(1500):
                with self.subTest(seed=seed):
                    self._check(random.Random(seed), random_dependent_fleet, deps.Shared)


class Deadline(RandomRequirements):
    """A request just past its time for ranking ranks no sets, and still keeps every rule."""

    class Late(dict):
        def __init__(self, releases, requires):
            super().__init__(releases)
            self.deadline = time.monotonic() - planner.RANK_GRACE - 0.001

    def test_keep_every_rule(self):
        with mock.patch.object(planner._Search, "completions",
                               side_effect=AssertionError("ranked past the deadline")):
            for seed in range(500):
                with self.subTest(seed=seed):
                    self._check(random.Random(seed), random_dependent_fleet, self.Late)

    def test_long_past_it_the_plan_still_keeps_rule_three(self):
        requires = {(API, N1): (need(LIBZ, N1, N2),), (API, N2): (need(LIBZ, N2),)}
        fleet = {f"d{i}": deployment({API: N1, LIBZ: N1}) for i in range(20)}
        releases = self.Late({API: (N1, N2), LIBZ: (N1, N2)}, requires)
        releases.deadline = 0.0
        got = run(fleet, releases, {"A1": advisory(LIBZ, (None, N2))}, requires=requires,
                  slots=40)
        for deployment_id, dep in fleet.items():
            moves = {u.package: u.version for u in got if u.deployment_id == deployment_id}
            self.assertTrue(holds_after(dep.packages, moves, requires))
        self.assertLessEqual(slots_taken(got), 40)

    test_keep_every_rule_where_requirements_are_tangled = None
    test_keep_every_rule_when_the_ranking_search_is_cut_short = None


class CostBound(unittest.TestCase):
    """A set that cannot fit is ruled out without searching for it: here every move drags a
    whole chain of pinned packages along."""

    def test_a_pinned_chain_needs_as_many_slots_as_it_is_long(self):
        names = [("plain", f"p{i:02}") for i in range(12)]
        requires = {(names[i], v): tuple((q, v, (v[0] + 1, 0)) for q in names[i + 1:i + 4])
                    for i in range(11) for v in (N1, N2)}
        releases = {name: (N1, N2) for name in names}
        fleet = {f"d{i}": deployment({name: N1 for name in names}) for i in range(3)}
        advisories = {f"A{i}": advisory(name, (None, N2)) for i, name in enumerate(names)}
        for slots, moved in ((11, 0), (12, 12), (25, 24), (36, 36)):
            got = run(fleet, releases, advisories, requires=requires, slots=slots)
            self.assertEqual(len(got), moved, slots)


def random_dependent_fleet(rng):
    """(day, slots, deployments, releases, advisories, fix_by, requires), small enough to
    search exhaustively and dense in requirements."""
    versions = [(1, minor, 0) for minor in range(rng.randint(2, 5))]
    names = [ZLIB, LIBQ, ("plain", "api"), WREN, ("wren", "api"), HERON, ("heron", "api")]
    names = rng.sample(names, rng.randint(2, 5))
    releases = {pk: tuple(sorted(rng.sample(versions, rng.randint(1, len(versions)))))
                for pk in names if rng.random() < 0.95}
    requires = {}
    density = rng.choice((0.15, 0.35, 0.7))
    for pk in names:
        peers = [other for other in names if other != pk and other[0] == pk[0]]
        for version in versions:
            if peers and rng.random() < density:
                wanted = []
                for other in rng.sample(peers, rng.randint(1, len(peers))):
                    low, high = sorted(rng.sample(versions, 2))
                    wanted.append((other, rng.choice((low, None)), rng.choice((high, None))))
                requires[pk, version] = tuple(wanted)
    advisories = {}
    for number in range(rng.randint(1, 8)):
        low, high = sorted(rng.sample(versions, 2))
        advisories[f"A{number}"] = advisory(
            rng.choice(names), (rng.choice((low, None)), rng.choice((high, None))),
            severity=rng.randint(0, 100), likelihood=rng.randint(0, 1000),
            exploited_day=rng.choice((None, 0)))
    day, slots = rng.randint(0, 30), rng.randint(0, 9)
    deployments = {}
    for number in range(rng.randint(1, 7)):
        deployments[f"d{number}"] = deployment(
            {pk: rng.choice(versions) for pk in names if rng.random() < 0.85},
            criticality=rng.randint(1, 5),
            windows=tuple(sorted(rng.sample(range(7), rng.randint(3, 7)))))
    fix_by = {key: rng.randint(0, 60) for key in open_exposures(deployments, advisories)}
    return day, slots, deployments, releases, advisories, fix_by, requires


def random_tangled_fleet(rng):
    """Like `random_dependent_fleet`, with more packages in one ecosystem, requirements that
    mostly ask for "about as new as me", and more slots."""
    versions = [(1, minor, 0) for minor in range(rng.randint(3, 6))]
    ecosystems = rng.choice((("plain",), ("wren",), ("plain", "wren")))
    names = [(rng.choice(ecosystems), f"p{number}") for number in range(rng.randint(3, 6))]
    releases = {pk: tuple(sorted(rng.sample(versions, rng.randint(1, len(versions)))))
                for pk in names}
    requires = {}
    density = rng.choice((0.3, 0.6, 1.0))
    for pk in names:
        peers = [other for other in names if other != pk and other[0] == pk[0]]
        for index, version in enumerate(versions):
            if not peers or rng.random() >= density:
                continue
            wanted = []
            for other in rng.sample(peers, rng.randint(1, min(2, len(peers)))):
                if rng.random() < 0.5:
                    low = versions[max(0, index - rng.randint(0, 1))]
                    high = rng.choice((None, versions[min(len(versions) - 1,
                                                          index + rng.randint(1, 3))]))
                    if high is not None and high <= low:
                        high = None
                else:
                    low, high = sorted(rng.sample(versions, 2))
                    low, high = rng.choice((low, None)), rng.choice((high, None))
                wanted.append((other, low, high))
            requires[pk, version] = tuple(wanted)
    advisories = {}
    for number in range(rng.randint(2, 12)):
        low, high = sorted(rng.sample(versions, 2))
        advisories[f"A{number}"] = advisory(
            rng.choice(names), (rng.choice((low, None)), rng.choice((high, None))),
            severity=rng.randint(0, 100), likelihood=rng.randint(0, 1000),
            exploited_day=rng.choice((None, 0)))
    day, slots = rng.randint(0, 30), rng.randint(0, 14)
    old = rng.random() < 0.5
    deployments = {}
    for number in range(rng.randint(1, 10)):
        deployments[f"d{number}"] = deployment(
            {pk: rng.choice(versions[:2] if old else versions)
             for pk in names if rng.random() < 0.9},
            criticality=rng.randint(1, 5))
    fix_by = {key: rng.randint(0, 60) for key in open_exposures(deployments, advisories)}
    return day, slots, deployments, releases, advisories, fix_by, requires


class HashSeeds(unittest.TestCase):
    def test_the_plan_does_not_depend_on_the_hash_seed(self):
        script = ("import random, test_planner as t\n"
                  "for seed in range(400):\n"
                  "    print(t.plan(*t.random_dependent_fleet(random.Random(seed))))\n")
        here = os.path.dirname(os.path.abspath(__file__))
        said = {subprocess.run([sys.executable, "-c", script], cwd=here, check=True,
                               capture_output=True, text=True,
                               env={**os.environ, "PYTHONHASHSEED": seed,
                                    "PYTHONDONTWRITEBYTECODE": "1"}).stdout
                for seed in ("1", "2", "3")}
        self.assertEqual(len(said), 1)


if __name__ == "__main__":
    unittest.main()
