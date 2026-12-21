"""API checks of the service core, standard library only.

Run from stage-1:  python -m unittest discover -s tests -p "test_api*.py"
Each test class starts the real server as a subprocess on a free port with its own data dir.
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
RESET = {
    "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}
A1 = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 100, "day": 0}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Server:
    def __init__(self, data_dir):
        self.data_dir, self.port, self.proc = data_dir, free_port(), None

    def start(self):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data_dir)
        self.proc = subprocess.Popen([sys.executable, "-u", "server.py"], cwd=ROOT, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if self.call("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    def kill(self):
        self.proc.kill()          # SIGKILL equivalent: no chance to shut down
        self.proc.wait()

    def call(self, method, path, body=None, token=None, key=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key:
            headers["Idempotency-Key"] = key
        data = raw if raw is not None else (None if body is None else json.dumps(body))
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        text = resp.read().decode()
        conn.close()
        return resp.status, (json.loads(text) if text else None)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.srv = Server(self.dir)
        self.srv.start()
        self.assertEqual(self.srv.call("POST", "/_test/reset", RESET)[0], 204)
        self.n = 0

    def tearDown(self):
        self.srv.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def post(self, token, path, body, key=None):
        self.n += 1
        return self.srv.call("POST", path, body, token, key or f"k{self.n}")

    def get(self, token, path):
        return self.srv.call("GET", path, None, token)

    def libz(self):
        for version in ("1.0.0", "1.2.0"):
            self.assertEqual(self.post(FEED, "/releases", {"package": "libz", "version": version, "day": 0})[0], 201)
        self.assertEqual(self.post(FEED, "/advisories", A1)[0], 201)
        self.assertEqual(self.post(SCANNER, "/deployments/d1/scans",
                                   {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})[0], 200)


class Contract(Base):
    def test_auth_order(self):
        self.assertEqual(self.srv.call("GET", "/summary")[0], 401)
        self.assertEqual(self.get("nope", "/summary")[0], 401)
        self.assertEqual(self.get(FEED, "/summary")[0], 403)
        self.assertEqual(self.get("tok-t1", "/summary")[0], 403)
        # permission is checked before the path id, the path id before the body
        self.assertEqual(self.post(FEED, "/deployments/nope/scans", {})[0], 403)
        self.assertEqual(self.post(SCANNER, "/deployments/nope/scans", {})[0], 404)
        self.assertEqual(self.post(SCANNER, "/deployments/d1/scans", {})[0], 422)
        self.assertEqual(self.get("tok-t2", "/deployments/d1")[0], 404)
        self.assertEqual(self.get("tok-t1", "/deployments/d1")[0], 200)
        self.assertEqual(self.get(OPS, "/deployments/zz")[0], 404)

    def test_validation(self):
        bad = [{"package": "libz", "version": "1.2", "day": 0}, {"package": "libz", "version": "01.2.0", "day": 0},
               {"package": "libz", "version": "1.2.0", "day": -1}, {"package": "libz", "version": "1.2.0", "day": True},
               {"package": "Libz", "version": "1.2.0", "day": 0},
               {"package": "libz", "version": "1.2.0", "day": 0, "extra": 1},
               {"package": "libz", "version": "1.2.0"}, {"package": "libz", "version": "1234567890.0.0", "day": 0}]
        for body in bad:
            self.assertEqual(self.post(FEED, "/releases", body)[0], 422, body)
        self.assertEqual(self.srv.call("POST", "/releases", None, FEED, "k", raw="{nope")[0], 422)
        self.assertEqual(self.srv.call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, FEED)[0], 422)
        for body in ({**A1, "ranges": []}, {**A1, "severity": 101}, {**A1, "likelihood": 1001},
                     {**A1, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
                     {**A1, "ranges": [{"introduced": "1.0.0"}]}):
            self.assertEqual(self.post(FEED, "/advisories", body)[0], 422, body)
        self.assertEqual(self.post(OPS, "/deployments/d1/changes", {"day": 1})[0], 422)
        self.assertEqual(self.post(OPS, "/deployments/d1/changes", {"day": 1, "windows": [1, 1]})[0], 422)
        self.assertEqual(self.post(OPS, "/deployments/d1/changes", {"day": 1, "criticality": 6})[0], 422)
        self.assertEqual(self.post(OPS, "/tokens", {"role": "feed", "team_id": "t1", "token": "x", "day": 0})[0], 422)
        self.assertEqual(self.post(OPS, "/tokens", {"token": "x", "day": 0})[0], 422)
        self.assertEqual(self.post(OPS, "/plans", {"day": 0, "slots": 1001})[0], 422)
        self.assertEqual(self.get(OPS, "/exposures?limit=0")[0], 422)
        self.assertEqual(self.get(OPS, "/exposures?limit=501")[0], 422)
        self.assertEqual(self.get(OPS, "/exposures?after=d1")[0], 422)
        self.assertEqual(self.get(OPS, "/exposures?deployment_id=zz")[0], 404)
        self.assertEqual(self.get("tok-t2", "/exposures?deployment_id=d1")[0], 404)

    def test_exposure_lifecycle_and_summary(self):
        self.libz()
        status, got = self.get(OPS, "/exposures")
        self.assertEqual(got["exposures"], [{"deployment_id": "d1", "advisory_id": "A1",
                                              "ecosystem": "plain", "package": "libz",
                                              "version": "1.0.0", "via": ["libz"], "opened_day": 0,
                                              "fix_by": 30, "exploited": False, "overdue": False,
                                              "accepted_until": None}])
        self.assertFalse(got["has_more"])
        self.assertEqual(self.get("tok-t2", "/exposures")[1]["exposures"], [])
        self.assertEqual(self.get(OPS, "/summary")[1]["risk"], 3 * 75)
        self.assertEqual(self.post(FEED, "/advisories/A1/exploited", {"day": 1})[0], 200)
        self.assertEqual(self.post(FEED, "/advisories/A1/exploited", {"day": 2})[0], 409)
        summary = self.get(OPS, "/summary")[1]
        self.assertEqual((summary["day"], summary["exploited_open"], summary["risk"]), (1, 1, 2250))
        self.assertEqual(self.post(OPS, "/deployments/d1/changes", {"day": 31, "criticality": 5})[0], 200)
        summary = self.get(OPS, "/summary")[1]
        self.assertEqual((summary["overdue"], summary["risk"]), (1, 5 * 75 * 10 * 5))
        self.assertTrue(self.get(OPS, "/exposures")[1]["exposures"][0]["overdue"])
        self.assertEqual(self.post(SCANNER, "/deployments/d1/scans",
                                   {"day": 31, "packages": [{"package": "libz", "version": "1.2.0"}]})[0], 200)
        self.assertEqual(self.get(OPS, "/exposures")[1]["exposures"], [])
        self.assertEqual(self.post(SCANNER, "/deployments/d1/scans",
                                   {"day": 31, "packages": [{"package": "libz", "version": "9.0.0"}]})[0], 409)

    def test_pagination(self):
        for version in ("1.0.0", "1.2.0"):
            self.post(FEED, "/releases", {"package": "libz", "version": version, "day": 0})
        for d in ("d1", "d2", "d3"):
            self.post(SCANNER, f"/deployments/{d}/scans",
                      {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        for adv in ("B", "A"):
            self.post(FEED, "/advisories", {**A1, "advisory_id": adv})
        seen, after = [], None
        while True:
            _, page = self.get(OPS, "/exposures?limit=4" + (f"&after={after}" if after else ""))
            seen += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
            if not page["has_more"]:
                break
            last = page["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        self.assertEqual(seen, [(d, a) for d in ("d1", "d2", "d3") for a in ("A", "B")])
        self.assertEqual(len(self.get(OPS, "/exposures?deployment_id=d2")[1]["exposures"]), 2)
        self.assertEqual(len(self.get("tok-t1", "/exposures")[1]["exposures"]), 4)

    def test_tokens(self):
        self.assertEqual(self.post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 3}),
                         (200, {"token": {"role": "feed", "day": 3}}))
        self.assertEqual(self.post(FEED, "/releases", {"package": "a", "version": "1.0.0", "day": 3})[0], 401)
        self.assertEqual(self.post("feed-2", "/releases", {"package": "a", "version": "1.0.0", "day": 3})[0], 201)
        for taken in (FEED, "feed-2", OPS, "tok-t1", SCANNER):
            self.assertEqual(self.post(OPS, "/tokens", {"team_id": "t2", "token": taken, "day": 3})[1]["error"]["code"],
                             "token_taken")
        self.assertEqual(self.post(OPS, "/tokens", {"team_id": "zz", "token": "q", "day": 3})[0], 404)
        self.assertEqual(self.post(OPS, "/tokens", {"team_id": "t2", "token": "t2-new", "day": 3})[0], 200)
        self.assertEqual(self.get("tok-t2", "/deployments/d2")[0], 401)
        self.assertEqual(self.get("t2-new", "/deployments/d2")[0], 200)

    def test_stale_and_idempotency(self):
        body = {"package": "libz", "version": "1.0.0", "day": 5}
        first = self.post(FEED, "/releases", body, "same")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.post(FEED, "/releases", body, "same"), first)
        self.assertEqual(self.post(FEED, "/releases", {**body, "version": "1.1.0"}, "same")[1]["error"]["code"],
                         "idempotency_key_reuse")
        self.assertEqual(self.post(FEED, "/advisories", {**A1, "day": 5}, "same")[1]["error"]["code"],
                         "idempotency_key_reuse")
        dup = self.post(FEED, "/releases", body, "dup")
        self.assertEqual((dup[0], dup[1]["error"]["code"]), (409, "already_released"))
        self.assertEqual(self.post(FEED, "/releases", body, "dup"), dup)
        stale = self.post(FEED, "/releases", {**body, "version": "2.0.0", "day": 4}, "stale")
        self.assertEqual((stale[0], stale[1]["error"]["code"]), (409, "stale_time"))
        # a repeat is recognised before the stale check
        self.assertEqual(self.post(FEED, "/releases", {**body, "day": 5}, "same"), first)
        # a new token keeps the caller's keys
        self.post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 5})
        self.assertEqual(self.post("feed-2", "/releases", body, "same"), first)

    def test_plan_rules(self):
        self.libz()
        self.assertEqual(self.post(OPS, "/plans", {"day": 1, "slots": 5})[1]["plan"]["upgrades"], [])
        status, plan = self.post(OPS, "/plans", {"day": 7, "slots": 5})
        self.assertEqual((status, plan["plan"]["upgrades"]),
                         (201, [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                 "version": "1.2.0"}]))
        self.assertEqual(self.post(OPS, "/plans", {"day": 7, "slots": 5})[1]["error"]["code"], "already_planned")
        self.assertEqual(self.post(OPS, "/plans", {"day": 0, "slots": 5})[1]["error"]["code"], "stale_time")
        self.assertEqual(self.post(OPS, "/plans", {"day": 14, "slots": 0})[1]["plan"]["upgrades"], [])
        # a plan changes nothing a deployment runs
        self.assertEqual(self.get(OPS, "/deployments/d1")[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

    def test_concurrent_repeats_make_one_release(self):
        results = []

        def one():
            results.append(self.srv.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                                         FEED, "race"))
        threads = [threading.Thread(target=one) for _ in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual({(s, json.dumps(b)) for s, b in results}.__len__(), 1)
        self.assertEqual(results[0][0], 201)


class Durability(Base):
    def snapshot(self):
        return [self.get(OPS, p) for p in ("/summary", "/exposures", "/deployments/d1", "/advisories/A1")]

    def test_sigkill_keeps_everything(self):
        self.libz()
        first = self.post(OPS, "/plans", {"day": 7, "slots": 3}, "planned")
        self.post(OPS, "/tokens", {"role": "scanner", "token": "scan-2", "day": 7}, "rot")
        before = self.snapshot()
        self.srv.kill()
        self.srv.start()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.post(OPS, "/plans", {"day": 7, "slots": 3}, "planned"), first)
        self.assertEqual(self.post(OPS, "/tokens", {"team_id": "t1", "token": SCANNER, "day": 7})[1]["error"]["code"],
                         "token_taken")
        self.assertEqual(self.get("scan-2", "/summary")[0], 403)
        self.assertEqual(self.post(OPS, "/plans", {"day": 7, "slots": 3}, "new")[1]["error"]["code"], "already_planned")

    def test_export_import_round_trip(self):
        self.libz()
        self.post(OPS, "/plans", {"day": 7, "slots": 3}, "planned")
        before = self.snapshot()
        status, doc = self.srv.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(self.srv.call("POST", "/_test/reset", RESET)[0], 204)
        self.assertEqual(self.get(OPS, "/exposures")[1]["exposures"], [])
        self.assertEqual(self.srv.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.post(OPS, "/plans", {"day": 7, "slots": 3}, "planned")[0], 201)
        self.srv.kill()
        self.srv.start()
        self.assertEqual(self.snapshot(), before)

    def test_bad_imports_change_nothing(self):
        self.libz()
        before = self.snapshot()
        _, doc = self.srv.call("GET", "/_test/export")
        broken = dict(doc, highest_day=99)
        for bad in ({}, [], {"format": "x"}, broken, {**doc, "digest": "0" * 64}):
            self.assertEqual(self.srv.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.srv.call("POST", "/_test/import", None, raw="not json")[0], 422)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.srv.call("POST", "/_test/reset", {"teams": []})[0], 422)
        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
