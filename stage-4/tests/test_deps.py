"""deps.py: via, valid and bundle on small worlds, bundle against exhaustive enumeration."""
import itertools
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import deps  # noqa: E402

W = "wren"


def p(name):
    return (W, name)


def v(major, minor=0, patch=0):
    return (major, minor, patch)


def req(*items):
    return tuple((p(name), low, high) for name, low, high in items)


class Via(unittest.TestCase):
    def test_roots_reach_what_they_require(self):
        running = {p("api"): v(1), p("worker"): v(1), p("libz"): v(1), p("lone"): v(1)}
        requires = {(p("api"), v(1)): req(("libz", v(1), v(2))),
                    (p("worker"), v(1)): req(("libz", None, None))}
        got = deps.via(running, requires)
        self.assertEqual(got[p("libz")], ("api", "worker"))
        self.assertEqual(got[p("api")], ("api",))
        self.assertEqual(got[p("lone")], ("lone",))

    def test_chains_diamonds_and_a_requirement_that_does_not_hold(self):
        running = {p("t"): v(1), p("a"): v(1), p("b"): v(1), p("c"): v(9)}
        requires = {(p("t"), v(1)): req(("a", None, None), ("b", None, None)),
                    (p("a"), v(1)): req(("c", v(1), v(2))),         # c runs 9: broken, still an edge
                    (p("b"), v(1)): req(("c", None, None))}
        got = deps.via(running, requires)
        self.assertEqual({k[1]: names for k, names in got.items()},
                         {"t": ("t",), "a": ("t",), "b": ("t",), "c": ("t",)})

    def test_cycles_and_packages_that_are_not_installed(self):
        running = {p("ping"): v(1), p("pong"): v(1), p("x"): v(1)}
        requires = {(p("ping"), v(1)): req(("pong", None, None)),
                    (p("pong"), v(1)): req(("ping", None, None)),
                    (p("x"), v(1)): req(("missing", None, None))}
        got = deps.via(running, requires)
        self.assertEqual((got[p("ping")], got[p("pong")], got[p("x")]), ((), (), ("x",)))

    def test_two_roots_in_name_order(self):
        running = {p("z"): v(1), p("a"): v(1), p("m"): v(1)}
        requires = {(p("z"), v(1)): req(("m", None, None)), (p("a"), v(1)): req(("m", None, None))}
        self.assertEqual(deps.via(running, requires)[p("m")], ("a", "z"))

    def test_other_ecosystems_are_other_packages(self):
        running = {("wren", "libz"): v(1), ("heron", "libz"): v(1), ("heron", "app"): v(1)}
        requires = {(("heron", "app"), v(1)): ((("heron", "libz"), None, None),)}
        got = deps.via(running, requires)
        self.assertEqual(got[("wren", "libz")], ("libz",))
        self.assertEqual(got[("heron", "libz")], ("app",))


class Valid(unittest.TestCase):
    """The spec's example: libz, api and worker at 1.0.0, a window and three slots."""

    def setUp(self):
        self.running = {p("libz"): v(1), p("api"): v(1), p("worker"): v(1)}
        self.requires = {
            (p("api"), v(1)): req(("libz", None, v(1, 1))),
            (p("worker"), v(1)): req(("libz", None, v(1, 1))),
            (p("api"), v(2)): req(("libz", v(1, 1), None)),
            (p("worker"), v(2)): req(("libz", v(1, 1), v(2))),
        }

    def test_the_example(self):
        r, q = self.running, self.requires
        self.assertTrue(deps.valid(r, {p("libz"): v(1, 1), p("api"): v(2), p("worker"): v(2)}, q))
        self.assertFalse(deps.valid(r, {p("libz"): v(1, 1)}, q))           # breaks both clients
        self.assertFalse(deps.valid(r, {p("libz"): v(1, 1), p("api"): v(2)}, q))
        self.assertFalse(deps.valid(r, {p("libz"): v(2), p("api"): v(2), p("worker"): v(2)}, q))
        self.assertTrue(deps.valid(r, {}, q))

    def test_only_requirements_of_or_on_a_changed_package_count(self):
        # api already runs outside what it requires; an unrelated upgrade does not matter
        running = {p("libz"): v(3), p("api"): v(1), p("other"): v(1)}
        self.assertTrue(deps.valid(running, {p("other"): v(2)}, self.requires))
        self.assertFalse(deps.valid(running, {p("api"): v(1, 5)}, {(p("api"), v(1, 5)): req(("libz", None, v(2)))}))

    def test_a_requirement_on_a_package_that_is_not_installed_fails_a_changed_source(self):
        running = {p("api"): v(1)}
        self.assertFalse(deps.valid(running, {p("api"): v(2)}, {(p("api"), v(2)): req(("libz", None, None))}))
        self.assertTrue(deps.valid(running, {p("api"): v(2)}, {}))

    def test_removed_requirements_impose_nothing(self):
        # the new api no longer requires libz, so libz may leave the range of the old one
        running = {p("libz"): v(1), p("api"): v(1)}
        requires = {(p("api"), v(1)): req(("libz", None, v(1, 1)))}
        self.assertTrue(deps.valid(running, {p("libz"): v(2), p("api"): v(2)}, requires))
        self.assertFalse(deps.valid(running, {p("libz"): v(2)}, requires))


class Bundle(unittest.TestCase):
    def setUp(self):
        self.running = {p("libz"): v(1), p("api"): v(1), p("worker"): v(1)}
        self.requires = {
            (p("api"), v(1)): req(("libz", None, v(1, 1))),
            (p("worker"), v(1)): req(("libz", None, v(1, 1))),
            (p("api"), v(2)): req(("libz", v(1, 1), None)),
            (p("worker"), v(2)): req(("libz", v(1, 1), v(2))),
        }
        self.releases = {p("libz"): (v(1), v(1, 1), v(2)), p("api"): (v(1), v(2)),
                         p("worker"): (v(1), v(2))}

    def find(self, remaining, targets=(v(1, 1),), **extra):
        args = dict(chosen={}, package=p("libz"), targets=targets, releases=self.releases,
                    requires=self.requires, paid=set(), remaining=remaining)
        args.update(extra)
        return deps.bundle(self.running, **args)

    def test_three_slots_move_the_clients_with_libz_and_two_do_not(self):
        got = self.find(3)
        self.assertEqual(got, {p("libz"): v(1, 1), p("api"): v(2), p("worker"): v(2)})
        self.assertIsNone(self.find(2))
        self.assertIsNone(self.find(0))

    def test_libz_two_would_break_the_worker(self):
        self.assertIsNone(self.find(3, targets=(v(2),)))
        self.assertEqual(self.find(3, targets=(v(1, 1), v(2))),
                         {p("libz"): v(1, 1), p("api"): v(2), p("worker"): v(2)})

    def test_paid_upgrades_cost_nothing(self):
        paid = {(p("api"), v(2)), (p("worker"), v(2)), (p("libz"), v(1, 1))}
        self.assertEqual(len(self.find(0, paid=paid)), 3)
        self.assertIsNone(self.find(1, paid={(p("api"), v(2))}))
        self.assertEqual(len(self.find(2, paid={(p("api"), v(2))})), 3)

    def test_plain_packages_pay_one_each_whatever_was_paid(self):
        running = {("plain", "a"): v(1), ("plain", "b"): v(1)}
        requires = {(("plain", "a"), v(1)): ((("plain", "b"), None, v(2)),),
                    (("plain", "a"), v(2)): ()}
        releases = {("plain", "a"): (v(1), v(2)), ("plain", "b"): (v(1), v(2))}
        # a's requirement on b < 2: moving b needs a to move too (a 2 requires nothing)
        got = deps.bundle(running, {}, ("plain", "b"), (v(2),), releases, requires,
                          {(("plain", "b"), v(2))}, 5)
        self.assertEqual(got, {("plain", "b"): v(2), ("plain", "a"): v(2)})
        self.assertIsNone(deps.bundle(running, {}, ("plain", "b"), (v(2),), releases, requires, set(), 1))

    def test_what_is_chosen_stays(self):
        # worker is already going to 2: only api has to follow libz
        chosen = {p("worker"): v(2)}
        got = self.find(2, chosen=chosen)
        self.assertEqual(got, {p("libz"): v(1, 1), p("api"): v(2)})
        # a chosen worker 1.x -> nothing else; but a chosen api that wants libz < 1.1
        self.assertIsNone(self.find(3, chosen={p("api"): v(1, 5)},
                                    releases={**self.releases, p("api"): (v(1), v(1, 5), v(2))},
                                    requires={**self.requires, (p("api"), v(1, 5)): req(("libz", None, v(1, 1)))}))

    def test_missing_required_package_kills_the_branch(self):
        requires = {(p("libz"), v(1, 1)): req(("absent", None, None))}
        self.assertIsNone(deps.bundle(self.running, {}, p("libz"), (v(1, 1),), self.releases,
                                      requires, set(), 9))

    def test_search_limit_is_not_an_answer(self):
        with self.assertRaises(deps.SearchLimit):
            self.find(3, limit=0)
        self.assertIsNotNone(self.find(3, limit=50))


class BundleMemo(unittest.TestCase):
    """deps.Shared: one memo for every caller of bundle in a request."""

    def setUp(self):
        self.running = {p("libz"): v(1), p("api"): v(1), p("worker"): v(1)}
        self.requires = {
            (p("api"), v(1)): req(("libz", None, v(1, 1))),
            (p("worker"), v(1)): req(("libz", None, v(1, 1))),
            (p("api"), v(2)): req(("libz", v(1, 1), None)),
            (p("worker"), v(2)): req(("libz", v(1, 1), v(2))),
        }
        self.shared = deps.Shared({p("libz"): (v(1), v(1, 1), v(2)), p("api"): (v(1), v(2)),
                                   p("worker"): (v(1), v(2))}, self.requires)

    def find(self, remaining, paid=(), **extra):
        args = dict(chosen={}, package=p("libz"), targets=(v(1, 1),), releases=self.shared,
                    requires=self.requires, paid=set(paid), remaining=remaining)
        args.update(extra)
        return deps.bundle(self.running, **args)

    def test_an_equal_question_is_answered_once(self):
        first = self.find(3)
        self.assertEqual((self.shared.hits, self.shared.misses), (0, 1))
        self.assertEqual(self.find(3), first)
        self.assertEqual(self.find(3), first)
        self.assertEqual(self.shared.hits, 2)
        again = self.find(3)
        again[p("libz")] = v(9)                 # the caller's copy is its own
        self.assertEqual(self.find(3), first)

    def test_a_found_set_holds_between_its_cost_and_the_budget_it_was_found_for(self):
        self.find(5)
        self.assertEqual(len(self.find(3)), 3)
        self.assertIsNone(self.find(2))         # below its cost: not answered from the memo
        self.assertEqual(self.shared.hits, 1)

    def test_a_proven_none_holds_for_less_but_not_for_more(self):
        self.assertIsNone(self.find(2))
        hits = self.shared.hits
        self.assertIsNone(self.find(1))
        self.assertIsNone(self.find(0))
        self.assertEqual(self.shared.hits, hits + 2)
        self.assertEqual(len(self.find(3)), 3)  # more budget: searched again, and found

    def test_another_deployment_paying_for_a_shared_target_makes_it_fit(self):
        self.assertIsNone(self.find(1, paid={(p("api"), v(2))}))
        self.assertIsNone(self.find(1, paid=()))
        got = self.find(1, paid={(p("api"), v(2)), (p("worker"), v(2))})
        self.assertEqual(got, {p("libz"): v(1, 1), p("api"): v(2), p("worker"): v(2)})
        self.assertIsNone(self.find(0, paid=()))

    def test_any_set_answers_and_the_smallest_set_share_what_they_may(self):
        # a proven none answers both kinds of question
        self.assertIsNone(self.find(2, any_set=True))
        hits = self.shared.hits
        self.assertIsNone(self.find(2))
        self.assertEqual(self.shared.hits, hits + 1)
        # a set found for "any" is no answer to "the smallest", whose answer then is stored
        shared = deps.Shared(self.shared, self.requires)
        self.shared = shared
        anyone = self.find(3, any_set=True)
        self.assertTrue(deps.valid(self.running, anyone, self.requires))
        self.assertEqual(shared.hits, 0)
        smallest = self.find(3)
        self.assertEqual(len(smallest), 3)
        self.assertEqual(shared.hits, 0)
        self.assertEqual(self.find(3, any_set=True), smallest)      # a smallest set serves "any"
        self.assertEqual(shared.hits, 1)

    def test_a_search_that_stopped_is_not_remembered(self):
        with self.assertRaises(deps.SearchLimit):
            self.find(3, limit=0)
        self.assertEqual(self.shared.memo, {})
        self.shared.deadline = 0.0              # long past
        with self.assertRaises(deps.SearchLimit):
            self.find(3)
        self.assertEqual(self.shared.memo, {})
        self.shared.deadline = None
        self.assertEqual(len(self.find(3)), 3)

    def test_the_deadline_stops_a_long_search(self):
        names = [("wren", f"c{i}") for i in range(30)]
        running = {n: v(1) for n in names}
        releases = deps.Shared({n: (v(1), v(2)) for n in names[:-1]} | {names[-1]: (v(1),)}, {})
        requires = {}
        for a, b in zip(names, names[1:]):                   # a lockstep chain: each needs the next
            requires[(a, v(2))] = ((b, v(2), None),)
        releases.requires = requires
        releases.deadline = deps.time.monotonic() + 0.05
        started = deps.time.monotonic()
        try:
            got = deps.bundle(running, {}, names[0], (v(2),), releases, requires, set(), 40)
        except deps.SearchLimit:
            got = "limit"
        self.assertLess(deps.time.monotonic() - started, 1.0)
        self.assertIn(got, (None, "limit"))

    def test_memo_gives_the_unmemoized_answer_on_random_worlds(self):
        rng = random.Random(5)
        helper = BundleAgainstEnumeration()
        shared_worlds = 0
        for _ in range(200):
            running, releases, requires, names = helper.world(rng)
            shared = deps.Shared(releases, requires)
            newer = {n: [x for x in releases[n] if x > running[n]] for n in names}
            candidates = [n for n in names if newer[n]]
            if not candidates:
                continue
            for _ in range(12):                       # many questions on one world: hits happen
                package = rng.choice(candidates)
                targets = tuple(newer[package][:2])
                chosen = {}
                others = [n for n in names if n != package and newer[n]]
                if others and rng.random() < 0.3:
                    c = rng.choice(others)
                    chosen[c] = rng.choice(newer[c])
                paid = {(n, newer[n][0]) for n in names if newer[n] and n[0] == "wren"
                        and rng.random() < 0.4}
                remaining = rng.randint(0, 4)
                args = (running, chosen, package, targets)
                self.assertEqual(
                    deps.bundle(*args, shared, requires, paid, remaining),
                    deps.bundle(*args, releases, requires, paid, remaining),
                    (running, chosen, package, targets, paid, remaining))
            shared_worlds += shared.hits > 0
        self.assertGreater(shared_worlds, 20)


class AnySetAgainstTheSmallest(unittest.TestCase):
    """`any_set` with a shared memo (and the upgrades it learns can never be part of a valid set)
    finds a set exactly when the smallest-set search does, on random worlds, many questions per
    deployment in the order the service asks them."""

    def test_random_worlds(self):
        rng = random.Random(21)
        helper = BundleAgainstEnumeration()
        checked = learned = 0
        for _ in range(250):
            running, releases, requires, names = helper.world(rng)
            newer = {n: [x for x in releases[n] if x > running[n]] for n in names}
            candidates = [n for n in names if newer[n]]
            if not candidates:
                continue
            shared = deps.Shared(releases, requires)
            paid = {(n, newer[n][0]) for n in names if newer[n] and n[0] == "wren" and rng.random() < 0.3}
            for remaining in (rng.randint(0, 4),) * 3 + (rng.randint(0, 6),):
                for package in sorted(candidates, key=lambda n: names.index(n), reverse=True):
                    targets = tuple(newer[package])
                    want = deps.bundle(running, {}, package, targets, releases, requires, paid, remaining)
                    got = deps.bundle(running, {}, package, targets, shared, requires, paid, remaining,
                                      any_set=True)
                    self.assertEqual(got is None, want is None, (running, package, targets, paid, remaining))
                    if got is not None:
                        self.assertTrue(deps.valid(running, got, requires))
                        self.assertLessEqual(BundleAgainstEnumeration.cost(got, paid), remaining)
                        self.assertIn(package, got)
                    checked += 1
            learned += sum(len(v) for d in shared.dead.values() for v in d.values())
        self.assertGreater(checked, 300)
        self.assertGreater(learned, 20)


class BundleAgainstEnumeration(unittest.TestCase):
    """Random small worlds: bundle finds a set exactly when one exists and no set is smaller."""

    @staticmethod
    def cost(changes, paid):
        groups, total = set(), 0
        for pk, key in changes.items():
            if pk[0] == "plain":
                total += 1
            elif (pk, key) not in paid and (pk, key) not in groups:
                groups.add((pk, key))
                total += 1
        return total

    def world(self, rng):
        names = [(rng.choice(["wren", "plain"]), f"p{i}") for i in range(rng.randint(2, 5))]
        running = {n: v(1) for n in names}
        releases = {n: tuple(v(1, m) for m in range(rng.randint(1, 4))) for n in names}
        requires = {}
        for n in names:
            for version in [v(1)] + list(releases[n]):
                wanted = []
                for d in rng.sample(names, rng.randint(0, min(2, len(names)))):
                    if d != n and d[0] == n[0]:
                        low = rng.choice([None, v(1), v(1, 1)])
                        high = rng.choice([None, v(1, 2), v(1, 3), v(2)])
                        if low is not None and high is not None and not low < high:
                            continue
                        wanted.append((d, low, high))
                requires[(n, version)] = tuple(wanted)
        return running, releases, requires, names

    def test_random_worlds(self):
        rng = random.Random(11)
        solved = 0
        for _ in range(400):
            running, releases, requires, names = self.world(rng)
            newer = {n: [x for x in releases[n] if x > running[n]] for n in names}
            package = rng.choice([n for n in names if newer[n]] or [None])
            if package is None:
                continue
            targets = tuple(newer[package][:2])
            others = [n for n in names if n != package]
            chosen = {}
            if others and rng.random() < 0.3:
                c = rng.choice(others)
                if newer[c]:
                    chosen[c] = rng.choice(newer[c])
            paid = {(n, newer[n][0]) for n in names if newer[n] and n[0] == "wren" and rng.random() < 0.3}
            remaining = rng.randint(0, 4)
            got = deps.bundle(running, chosen, package, targets, releases, requires, paid, remaining)
            best = None
            free = [n for n in names if n != package and n not in chosen]
            options = [[None] + newer[n] for n in free]
            for target in targets:
                for combo in itertools.product(*options):
                    extra = {package: target}
                    extra.update({n: x for n, x in zip(free, combo) if x is not None})
                    if self.cost(extra, paid) > remaining:
                        continue
                    if deps.valid(running, {**chosen, **extra}, requires):
                        if best is None or len(extra) < best:
                            best = len(extra)
            if best is None:
                self.assertIsNone(got, (running, chosen, package, targets, remaining))
            else:
                solved += 1
                self.assertIsNotNone(got, (running, chosen, package, targets, remaining))
                self.assertEqual(len(got), best)
                self.assertIn(package, got)
                self.assertIn(got[package], targets)
                self.assertLessEqual(self.cost(got, paid), remaining)
                self.assertTrue(deps.valid(running, {**chosen, **got}, requires))
                self.assertTrue(all(got[n] > running[n] and got[n] in releases[n] for n in got))
        self.assertGreater(solved, 100)


if __name__ == "__main__":
    unittest.main()
