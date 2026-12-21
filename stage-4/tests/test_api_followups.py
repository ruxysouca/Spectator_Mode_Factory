"""Follow-up checks: Idempotency-Key length rules and the logged planner fallback."""
import contextlib
import http.client
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import baseline  # noqa: E402
import vers  # noqa: E402
import service as service_mod  # noqa: E402
from test_api import A1, FEED, OPS, RESET, SCANNER, Base  # noqa: E402


WANT = [("d1", ("plain", "libz"), (1, 2, 0))]


class KeyLength(Base):
    def send(self, key_text, body):
        """POST /releases with a key written as UTF-8 bytes in the header."""
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        conn.putrequest("POST", "/releases")
        conn.putheader("Authorization", "Bearer " + FEED)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Idempotency-Key", key_text.encode("utf-8").decode("latin-1"))
        data = json.dumps(body).encode()
        conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        resp = conn.getresponse()
        text = resp.read().decode()
        conn.close()
        return resp.status, json.loads(text)

    def test_non_ascii_key_is_accepted_and_replayed(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.send("ключ-é-鍵", body)
        self.assertEqual(first[0], 201)
        self.assertEqual(self.send("ключ-é-鍵", body), first)
        other = self.send("ключ-é-鍵", {**body, "version": "1.1.0"})
        self.assertEqual(other[1]["error"]["code"], "idempotency_key_reuse")

    def test_length_is_counted_in_characters(self):
        body = {"package": "libz", "day": 0}
        self.assertEqual(self.send("é" * 200, {**body, "version": "1.0.0"})[0], 201)
        self.assertEqual(self.send("é" * 201, {**body, "version": "1.1.0"})[0], 422)
        self.assertEqual(self.send("x" * 201, {**body, "version": "1.1.0"})[0], 422)
        self.assertEqual(self.send("", {**body, "version": "1.1.0"})[0], 422)
        self.assertEqual(self.send("x", {**body, "version": "1.1.0"})[0], 201)

    def test_missing_key_is_refused(self):
        self.assertEqual(self.srv.call("POST", "/releases",
                                       {"package": "libz", "version": "1.0.0", "day": 0}, FEED)[0], 422)


class FallbackLogging(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.svc = service_mod.Service(self.dir)
        self.saved = service_mod._planner
        self.assertEqual(self.svc.handle("POST", "/_test/reset", None, None, json.dumps(RESET).encode())[0], 204)
        for n, version in enumerate(("1.0.0", "1.2.0")):
            self.call(FEED, "/releases", {"package": "libz", "version": version, "day": 0}, f"r{n}")
        self.call(FEED, "/advisories", A1, "a")
        self.call(SCANNER, "/deployments/d1/scans",
                  {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s")

    def tearDown(self):
        service_mod._planner = self.saved
        self.svc.store.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, token, path, body, key):
        status, _ = self.svc.handle("POST", path, "Bearer " + token, key, json.dumps(body).encode())
        self.assertIn(status, (200, 201))

    def plan_with(self, fake):
        service_mod._planner = fake
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            plan = self.svc._make_plan(7, 5)
        return plan, err.getvalue()

    def module(self, plan_fn):
        return types.SimpleNamespace(Deployment=baseline.Deployment, Advisory=baseline.Advisory,
                                     Upgrade=baseline.Upgrade, plan=plan_fn)

    def test_raising_planner_is_logged_and_replaced(self):
        def boom(*_args):
            raise RuntimeError("optimizer exploded")
        plan, err = self.plan_with(self.module(boom))
        self.assertEqual(plan, WANT)
        self.assertIn("[plan-fallback]", err)
        self.assertIn("optimizer exploded", err)

    def test_rule_breaking_planner_is_logged_and_replaced(self):
        cases = {
            "slots": lambda *a: [baseline.Upgrade("d1", ("plain", "libz"), (1, 2, 0))] * 6,
            "unreleased": lambda *a: [baseline.Upgrade("d1", ("plain", "libz"), (9, 9, 9))],
            "rule 4 (empty)": lambda *a: [],
        }
        for name, fn in cases.items():
            plan, err = self.plan_with(self.module(fn))
            self.assertEqual(plan, WANT, name)
            self.assertIn("[plan-fallback]", err, name)
            self.assertIn("rule 3 or 4", err, name)

    def test_valid_planner_logs_nothing(self):
        plan, err = self.plan_with(self.module(baseline.plan))
        self.assertEqual(plan, WANT)
        self.assertEqual(err, "")

    def test_missing_planner_is_logged(self):
        plan, err = self.plan_with(None)
        self.assertEqual(plan, WANT)
        self.assertIn("planner module unavailable", err)

    def test_baseline_shares_a_slot_between_upgrades_to_one_version(self):
        for n, version in enumerate(("1.0-1", "1.0-2", "1.1-1")):
            self.call(FEED, "/releases", {"ecosystem": "crane", "package": "libq", "version": version,
                                          "day": 0}, f"c{n}")
        self.call(FEED, "/advisories", {"advisory_id": "A2", "ecosystem": "crane", "package": "libq",
                                        "ranges": [{"introduced": None, "fixed": "1.0-2"}],
                                        "severity": 50, "likelihood": 10, "day": 0}, "a2")
        for dep in ("d2", "d3"):
            self.call(SCANNER, f"/deployments/{dep}/scans", {"day": 0, "packages": [
                {"ecosystem": "crane", "package": "libq", "version": "1.0-1"}]}, f"s{dep}")
        plan = self.svc._run_planner(baseline, 7, 2, self.svc._shared(None))     # 2 slots: d1's plain upgrade + one shared
        self.assertEqual(sorted(p for p in plan if p[1][0] == "crane"),
                         [("d2", ("crane", "libq"), vers.parse("crane", "1.0-2")),
                          ("d3", ("crane", "libq"), vers.parse("crane", "1.0-2"))])

    def test_planner_sees_the_v2_inputs(self):
        """Frozen deployments (and their fix_by pairs) and yanked releases are left out; the
        planner gets (ecosystem, name) package keys and version keys."""
        self.call(FEED, "/releases", {"package": "libz", "version": "1.3.0", "day": 0}, "r9")
        self.call(FEED, "/yanks", {"package": "libz", "version": "1.3.0", "day": 0}, "y1")
        self.call(SCANNER, "/deployments/d3/scans",
                  {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s3")
        self.call(OPS, "/freezes", {"deployment_id": "d3", "from": 7, "until": 7, "day": 0}, "f1")
        seen = {}

        def spy(*args):
            seen["args"] = args
            return baseline.plan(*args)
        plan, err = self.plan_with(self.module(spy))
        day, slots, deployments, releases, advisories, fix_by, requires = seen["args"]
        self.assertEqual((day, slots, err), (7, 5, ""))
        self.assertEqual(sorted(deployments), ["d1", "d2"])
        self.assertEqual(deployments["d1"].packages, {("plain", "libz"): (1, 0, 0)})
        self.assertEqual(releases[("plain", "libz")], ((1, 0, 0), (1, 2, 0)))
        self.assertEqual(advisories["A1"].package, ("plain", "libz"))
        self.assertEqual({pair[0] for pair in fix_by}, {"d1"})
        self.assertEqual(requires, {})         # no release requires anything here
        self.assertEqual(plan, WANT)


if __name__ == "__main__":
    unittest.main()
