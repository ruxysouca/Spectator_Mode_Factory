"""Version grammar and order of the four ecosystems (stage 2, "Versions").

Run from stage-2:  python -m unittest discover -s tests -p "test_vers*.py"
Set EXPOSURE_ORACLE_DIR to a directory holding the shipped world_2.py to also cross-check
random versions against it.
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vers  # noqa: E402
from vers import VersionError, parse  # noqa: E402


def key(eco, text):
    return parse(eco, text)


class Order(unittest.TestCase):
    def ascending(self, eco, *texts):
        keys = [key(eco, t) for t in texts]
        for a, b, ta, tb in zip(keys, keys[1:], texts, texts[1:]):
            self.assertLess(a, b, f"{eco}: {ta} should be older than {tb}")

    def same(self, eco, a, b):
        self.assertEqual(key(eco, a), key(eco, b), f"{eco}: {a} and {b} are the same version")

    def bad(self, eco, *texts):
        for text in texts:
            with self.assertRaises(VersionError, msg=f"{eco}: {text!r}"):
                parse(eco, text)

    def test_plain(self):
        self.ascending("plain", "0.0.0", "1.9.0", "1.10.0", "2.0.0", "123456789.0.0")
        self.bad("plain", "1.2", "1.2.3.4", "01.2.3", "1.2.3-rc1", "1.2.3\n", " 1.2.3", "",
                 "1234567890.0.0", "1.2.x", "١.٢.٣")

    def test_wren_precedence(self):
        self.ascending("wren", "1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta",
                       "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0")
        # spec rule 3: a numeric identifier is NEWER than an alphanumeric one (not semver)
        self.ascending("wren", "1.0.0-alpha", "1.0.0-1")
        self.ascending("wren", "1.0.0-alpha.beta", "1.0.0-alpha.1")
        self.ascending("wren", "2.0.0-rc.1", "2.0.0", "2.0.1-rc.1", "2.1.0-0")
        self.ascending("wren", "1.0.0-Z", "1.0.0-a")                  # strings: code point order
        self.ascending("wren", "1.0.0-a-b", "1.0.0-a-c")
        self.ascending("wren", "1.0.0-9", "1.0.0-10")                 # numbers, not strings

    def test_wren_build_metadata_is_ignored(self):
        self.same("wren", "1.4.0", "1.4.0+exp.7")
        self.same("wren", "1.4.0-rc.2", "1.4.0-rc.2+exp.7")
        self.same("wren", "1.4.0+a", "1.4.0+b.001")
        self.ascending("wren", "1.4.0-rc.2+zzz", "1.4.0+aaa")

    def test_wren_grammar(self):
        self.bad("wren", "1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a.01", "1.0.0-a..b",
                 "1.0.0-a_b", "1.0.0+a..b", "01.0.0", "1.0.0-1234567890", "1.0.0 ", "v1.0.0")
        parse("wren", "1.0.0-0")
        parse("wren", "1.0.0-a.0a")                  # alphanumeric: a digit and a letter
        parse("wren", "1.0.0+001")                   # build identifiers may have leading zeros

    def test_heron(self):
        self.ascending("heron", "1.4.2", "2.0.dev0", "2.0a1", "2.0a2", "2.0b1", "2.0rc1",
                       "2.0rc2", "2.0", "2.0.post1", "2.0.post3", "2.0.1.dev0", "2.0.1", "9.0",
                       "1!0.1")
        self.same("heron", "2.0", "2.0.0")
        self.same("heron", "2.0", "0!2.0.0.0.0")
        self.same("heron", "1", "1.0.0")
        self.same("heron", "2.0rc1", "2.0.0rc1")
        self.same("heron", "2.0.post0", "2.0.0.post0")
        self.ascending("heron", "1.0.0.1", "1.1")
        self.ascending("heron", "1!0.3", "2!0.1")
        self.assertNotEqual(key("heron", "1.0"), key("heron", "1.0.post0"))
        self.bad("heron", "", "2.0.0.0.0.0", "2.0c1", "2.0a", "2.0.post", "!1", "1!", "2.0-1",
                 "2.0.rc1", "2.0rc1.post1", "2.0 ", "01.0", "1.0a01", "2.0.dev", "v2.0",
                 "1234567890.0")

    def test_crane(self):
        self.ascending("crane", "1.0~rc1-1", "1.0-1", "1.0-2", "1.0.1-1", "1.1-1", "1.10-1",
                       "2:0.9~rc1-1")
        self.same("crane", "1.2", "1.2-0")
        self.same("crane", "1.2", "0:1.2")
        self.same("crane", "1.2-3", "0:1.2-3")
        self.same("crane", "1.01", "1.1")
        self.same("crane", "1.0-007", "1.0-7")
        self.ascending("crane", "1.2", "1.2-3")
        self.ascending("crane", "1~", "1", "1a", "1.", "1+")       # ~ < end < letters < . < +
        self.ascending("crane", "1~~", "1~", "1~a", "1")
        self.ascending("crane", "1A", "1a", "1b")                  # letters compare as strings
        self.ascending("crane", "1.0", "1.0.1", "1.0+dfsg.1")      # "." is older than "+"
        self.ascending("crane", "1.10+dfsg.1", "1.10+dfsg.2")
        self.ascending("crane", "1.2-1", "1.2-1+b1")
        self.ascending("crane", "1.0-1~rc1", "1.0-1")
        self.assertLess(key("crane", "9:0.1-1"), key("crane", "10:0.1-1"))
        self.bad("crane", "", "a1", "1.0-", "-1", "1.0-1-2", "1:", ":1.0", "1.0_1", "1.0 ",
                 "1234567890", "1.0-1234567890", "1.1234567890", "01:1.0", "1234567890:1.0",
                 "1.0\n")
        parse("crane", "123456789")
        parse("crane", "1.0-0001")

    def test_length_limit_is_64_characters(self):
        parse("wren", "1.0.0-" + "a" * 58)
        self.bad("wren", "1.0.0-" + "a" * 59)
        parse("crane", "1" + "a" * 63)
        self.bad("crane", "1" + "a" * 64)
        parse("heron", "1" + ".0" * 4)

    def test_unknown_ecosystem_and_types(self):
        self.bad("pip", "1.0.0")
        self.bad("plain", None, 1, 1.0, ["1.0.0"])
        self.assertIsNone(vers.try_parse("wren", "nope"))

    def test_inside_uses_the_ecosystem_order(self):
        rng = ((None, key("heron", "1!0")),)
        self.assertTrue(vers.inside(key("heron", "9.0"), rng))
        self.assertFalse(vers.inside(key("heron", "1!0.0"), rng))      # fixed is excluded
        both = ((key("wren", "1.0.0-rc.1"), key("wren", "1.0.0")),)
        self.assertTrue(vers.inside(key("wren", "1.0.0-rc.1+x"), both))
        self.assertFalse(vers.inside(key("wren", "1.0.0+x"), both))
        self.assertFalse(vers.inside(key("wren", "1.0.0-alpha"), both))


@unittest.skipUnless(os.environ.get("EXPOSURE_ORACLE_DIR"), "no oracle directory")
class Oracle(unittest.TestCase):
    def test_random_versions_agree_with_the_shipped_world(self):
        sys.path.insert(0, os.environ["EXPOSURE_ORACLE_DIR"])
        import world_2 as world
        rng = random.Random(5)
        number = lambda: str(rng.choice([0, 0, 1, 2, 9, 10, 99, 123456789, 1234567890, "01"]))

        def gen(eco):
            if eco == "plain":
                return ".".join(number() for _ in range(rng.choice([2, 3, 3, 4])))
            if eco == "wren":
                text = ".".join(number() for _ in range(3))
                if rng.random() < .6:
                    text += "-" + ".".join(rng.choice(["alpha", "1", "10", "rc", "a-b", "01", "Z"])
                                           for _ in range(rng.randint(1, 3)))
                return text + ("+" + rng.choice(["b1", "001"]) if rng.random() < .3 else "")
            if eco == "heron":
                text = (number() + "!" if rng.random() < .3 else "") + ".".join(
                    number() for _ in range(rng.randint(1, 6)))
                roll = rng.random()
                return text + (rng.choice(["a", "b", "rc"]) + number() if roll < .2 else
                               rng.choice([".post", ".dev"]) + number() if roll < .4 else "")
            text = (number() + ":" if rng.random() < .3 else "") + rng.choice(
                ["1", "0", "10", "01", "1a", "1.2", "1~", "1+dfsg", "a"]) + rng.choice(
                ["", "~rc1", ".1", "+x", "A", "."])
            return text + ("-" + rng.choice(["1", "0", "01", "a", "~", "2"]) if rng.random() < .5 else "")
        for eco in world.ECOSYSTEMS:
            parsed = []
            for _ in range(1500):
                text = gen(eco)
                try:
                    theirs = world.order(eco, text)
                except ValueError:
                    theirs = None
                ours = vers.try_parse(eco, text)
                self.assertEqual(theirs is None, ours is None, (eco, text))
                if ours is not None:
                    parsed.append((theirs, ours))
            for _ in range(5000):
                (a1, b1), (a2, b2) = rng.choice(parsed), rng.choice(parsed)
                self.assertEqual((a1 < a2) - (a1 > a2), (b1 < b2) - (b1 > b2), eco)


class Compare(unittest.TestCase):
    def test_compare_texts(self):
        self.assertEqual(vers.compare("plain", "1.2.0", "1.10.0"), -1)
        self.assertEqual(vers.compare("heron", "2.0", "2.0.0"), 0)
        self.assertEqual(vers.compare("wren", "1.0.0-1", "1.0.0-alpha"), 1)
        self.assertEqual(vers.compare("crane", "1.0~rc1", "1.0"), -1)
        self.assertTrue(issubclass(vers.VersionError, ValueError))
        with self.assertRaises(ValueError):
            vers.compare("plain", "1.2", "1.2.0")
        with self.assertRaises(ValueError):
            vers.compare("pip", "1", "1")


if __name__ == "__main__":
    unittest.main()
