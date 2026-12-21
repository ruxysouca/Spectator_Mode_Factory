"""Stage-2 API checks: ecosystems, same-version equivalence, yanks, freezes, shared slots,
the stage-1 import and the dashboard route.

Run from stage-2:  python -m unittest discover -s tests -p "test_api*.py"
"""
import http.client
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_api import FEED, OPS, RESET, SCANNER, Base  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "stage1_export.json")


def adv(advisory_id, ecosystem, package, introduced, fixed, severity=50, day=0):
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": 10, "day": day}


class Ecosystems(Base):
    def release(self, eco, package, *versions, day=0):
        for version in versions:
            status, body = self.post(FEED, "/releases", {"ecosystem": eco, "package": package,
                                                         "version": version, "day": day})
            self.assertEqual(status, 201, body)

    def scan(self, dep, *running, day=0):
        return self.post(SCANNER, f"/deployments/{dep}/scans", {"day": day, "packages": [
            {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})

    def test_a_package_is_its_ecosystem_and_its_name(self):
        self.release("wren", "libz", "1.0.0", "1.1.0")
        self.assertEqual(self.post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0})[0], 201)
        self.assertEqual(self.post(FEED, "/advisories", adv("A1", "wren", "libz", None, "1.1.0", 75))[0], 201)
        self.assertEqual(self.scan("d1", ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"))[0], 200)
        deployment = self.get(OPS, "/deployments/d1")[1]["deployment"]
        self.assertEqual(deployment["packages"], [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        rows = self.get(OPS, "/exposures")[1]["exposures"]
        self.assertEqual([(r["advisory_id"], r["ecosystem"], r["package"], r["version"]) for r in rows],
                         [("A1", "wren", "libz", "1.0.0")])
        record = self.get(OPS, "/advisories/A1")[1]["advisory"]
        self.assertEqual((record["ecosystem"], record["package"]), ("wren", "libz"))

    def test_records_in_order_of_ecosystem_then_package(self):
        self.release("heron", "aaa", "1.0")
        self.release("crane", "zzz", "1.0")
        self.release("plain", "mmm", "1.0.0")
        self.release("crane", "aaa", "1.0")
        self.assertEqual(self.scan("d1", ("heron", "aaa", "1.0"), ("crane", "zzz", "1.0"),
                                   ("plain", "mmm", "1.0.0"), ("crane", "aaa", "1.0"))[0], 200)
        got = [(p["ecosystem"], p["package"]) for p in
               self.get(OPS, "/deployments/d1")[1]["deployment"]["packages"]]
        self.assertEqual(got, [("crane", "aaa"), ("crane", "zzz"), ("heron", "aaa"), ("plain", "mmm")])

    def test_unknown_ecosystem_and_bad_versions_are_422(self):
        for eco in ("pip", "Wren", "", None, 5, ["wren"]):
            self.assertEqual(self.post(FEED, "/releases", {"ecosystem": eco, "package": "libz",
                                                           "version": "1.0.0", "day": 0})[0], 422, eco)
        self.assertEqual(self.post(FEED, "/advisories", adv("A1", "pip", "libz", None, "1.0.0"))[0], 422)
        self.assertEqual(self.post(FEED, "/yanks", {"ecosystem": "pip", "package": "libz",
                                                    "version": "1.0.0", "day": 0})[0], 422)
        self.assertEqual(self.scan("d1", ("pip", "libz", "1.0.0"))[0], 422)
        bad = {"plain": ["1.2", "1.2.3-rc1"], "wren": ["1.2", "1.0.0-01"],
               "heron": ["2.0c1", "1.2.3.4.5.6"], "crane": ["a1", "1.0-"]}
        for eco, texts in bad.items():
            for text in texts:
                self.assertEqual(self.post(FEED, "/releases", {"ecosystem": eco, "package": "libz",
                                                               "version": text, "day": 0})[0], 422, (eco, text))
        self.assertEqual(self.post(FEED, "/releases", {"ecosystem": "wren", "package": "libz",
                                                       "version": "1.0.0-" + "a" * 59, "day": 0})[0], 422)
        self.assertEqual(self.post(FEED, "/releases", {"ecosystem": "wren", "package": "libz",
                                                       "version": "1.0.0-" + "a" * 58, "day": 0})[0], 201)
        # a range's bounds are in the advisory's ecosystem
        self.assertEqual(self.post(FEED, "/advisories", adv("A2", "heron", "libz", None, "1.2.3"))[0], 201)
        self.assertEqual(self.post(FEED, "/advisories", adv("A3", "plain", "libz", None, "1.0"))[0], 422)
        self.assertEqual(self.post(FEED, "/advisories", adv("A4", "wren", "libz", "2.0.0", "2.0.0-rc.1"))[0], 422)
        self.assertEqual(self.post(FEED, "/advisories", adv("A5", "wren", "libz", "1.0.0", "1.0.0+x"))[0], 422)

    def test_one_version_written_two_ways(self):
        self.release("heron", "libz", "2.0")
        status, body = self.post(FEED, "/releases", {"ecosystem": "heron", "package": "libz",
                                                     "version": "2.0.0", "day": 0})
        self.assertEqual((status, body["error"]["code"]), (409, "already_released"))
        self.assertEqual(self.post(FEED, "/advisories", adv("A1", "heron", "libz", None, "2.0.0"))[0], 201)
        # the same version, written another way, is not inside a range fixed at it
        self.assertEqual(self.scan("d1", ("heron", "libz", "2.0"))[0], 200)
        self.assertEqual(self.get(OPS, "/exposures")[1]["exposures"], [])
        # a scan keeps the text it was given; the release keeps its own
        got = self.scan("d1", ("heron", "libz", "2.0.0"))[1]["deployment"]["packages"]
        self.assertEqual(got[0]["version"], "2.0.0")
        self.release("heron", "libz", "1.9")
        self.assertEqual(self.post(FEED, "/advisories", adv("A2", "heron", "libz", "1.0", "2.0.0.0"))[0], 201)
        self.assertEqual(self.scan("d1", ("heron", "libz", "1.9.0"))[0], 200)
        rows = self.get(OPS, "/exposures")[1]["exposures"]
        self.assertEqual([(r["advisory_id"], r["version"]) for r in rows], [("A1", "1.9.0"), ("A2", "1.9.0")])
        self.assertEqual(self.scan("d1", ("heron", "libz", "1.9"))[0], 200)
        self.assertEqual({r["version"] for r in self.get(OPS, "/exposures")[1]["exposures"]}, {"1.9"})
        self.assertEqual(self.scan("d1", ("heron", "libz", "3.0"))[1]["error"]["code"], "unknown_release")
        self.assertEqual(self.scan("d1", ("wren", "libz", "2.0.0"))[1]["error"]["code"], "unknown_release")

    def test_exposure_ecosystem_filter(self):
        self.release("wren", "libz", "1.0.0", "1.1.0")
        self.release("crane", "libq", "1.0-1", "1.0-2")
        self.post(FEED, "/advisories", adv("A1", "wren", "libz", None, "1.1.0"))
        self.post(FEED, "/advisories", adv("A2", "crane", "libq", None, "1.0-2"))
        self.scan("d1", ("wren", "libz", "1.0.0"), ("crane", "libq", "1.0-1"))
        for eco, want in (("wren", ["A1"]), ("crane", ["A2"]), ("heron", []), ("plain", [])):
            got = self.get(OPS, f"/exposures?ecosystem={eco}")[1]
            self.assertEqual([r["advisory_id"] for r in got["exposures"]], want, eco)
        self.assertEqual(len(self.get("tok-t1", "/exposures?ecosystem=crane&limit=1")[1]["exposures"]), 1)
        for bad in ("pip", "", "Wren", "wren,crane"):
            self.assertEqual(self.get(OPS, f"/exposures?ecosystem={bad}")[0], 422, bad)
        self.assertEqual(self.get(OPS, "/exposures?ecosystem=wren&deployment_id=zz")[0], 404)

    def test_paging_with_an_ecosystem_filter(self):
        self.release("wren", "libz", "1.0.0", "1.1.0")
        self.release("crane", "libq", "1.0-1", "1.0-2")
        for n in range(5):
            self.post(FEED, "/advisories", adv(f"W{n}", "wren", "libz", None, "1.1.0"))
            self.post(FEED, "/advisories", adv(f"C{n}", "crane", "libq", None, "1.0-2"))
        for d in ("d1", "d2"):
            self.scan(d, ("wren", "libz", "1.0.0"), ("crane", "libq", "1.0-1"))
        seen, after = [], None
        while True:
            _, page = self.get(OPS, "/exposures?ecosystem=crane&limit=3" + (f"&after={after}" if after else ""))
            seen += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
            if not page["has_more"]:
                break
            after = f"{page['exposures'][-1]['deployment_id']}/{page['exposures'][-1]['advisory_id']}"
        self.assertEqual(seen, [(d, f"C{n}") for d in ("d1", "d2") for n in range(5)])


class Yanks(Base):
    def setUp(self):
        super().setUp()
        for version in ("1.0", "2.0", "2.1"):
            self.post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": version, "day": 0})
        self.post(FEED, "/advisories", adv("A1", "heron", "libz", None, "2.0"))
        self.post(SCANNER, "/deployments/d3/scans", {"day": 0, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0"}]})

    def yank(self, version, token=FEED, day=0, key=None, ecosystem="heron"):
        return self.post(token, "/yanks", {"ecosystem": ecosystem, "package": "libz",
                                           "version": version, "day": day}, key)

    def test_a_yank_names_the_release_as_released(self):
        status, body = self.yank("2.0.0")
        self.assertEqual((status, body), (200, {"yank": {"ecosystem": "heron", "package": "libz",
                                                         "version": "2.0", "day": 0}}))

    def test_yank_refusals(self):
        self.assertEqual(self.yank("2.0", token=OPS)[0], 403)
        self.assertEqual(self.yank("2.0", token="nope")[0], 401)
        self.assertEqual(self.yank("9.0")[1]["error"]["code"], "unknown_release")
        self.assertEqual(self.yank("2.0", ecosystem="plain")[0], 422)           # not a plain version
        self.assertEqual(self.yank("2.0", ecosystem="crane")[1]["error"]["code"], "unknown_release")
        self.assertEqual(self.yank("2.0")[0], 200)
        status, body = self.yank("2.0.0")                                        # same version again
        self.assertEqual((status, body["error"]["code"]), (409, "already_yanked"))
        self.assertEqual(self.yank("zz")[0], 422)
        self.assertEqual(self.post(FEED, "/yanks", {"package": "libz", "version": "1.0.0", "day": 0, "x": 1})[0], 422)
        self.assertEqual(self.post(FEED, "/yanks", {"package": "libz", "day": 0})[0], 422)

    def test_a_yank_is_idempotent_and_raises_the_day(self):
        first = self.yank("2.0", day=4, key="y1")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.yank("2.0", day=4, key="y1"), first)
        self.assertEqual(self.get(OPS, "/summary")[1]["day"], 4)
        self.assertEqual(self.yank("2.1", day=3)[1]["error"]["code"], "stale_time")
        refusal = self.yank("2.0", day=5, key="y2")
        self.assertEqual(refusal[1]["error"]["code"], "already_yanked")
        self.assertEqual(self.yank("2.0", day=5, key="y2"), refusal)
        self.assertEqual(self.yank("2.1", day=5, key="y2")[1]["error"]["code"], "idempotency_key_reuse")

    def test_a_scan_may_still_report_a_yanked_release(self):
        self.assertEqual(self.yank("2.0")[0], 200)
        self.assertEqual(self.post(SCANNER, "/deployments/d3/scans", {"day": 1, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "2.0"}]})[0], 200)

    def test_a_plan_never_moves_to_a_yanked_release(self):
        self.assertEqual(self.yank("2.0")[0], 200)
        upgrades = self.post(OPS, "/plans", {"day": 0, "slots": 3})[1]["plan"]["upgrades"]
        self.assertEqual(upgrades, [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz",
                                     "version": "2.1"}])
        self.assertEqual(self.yank("2.1", day=1)[0], 200)
        self.assertEqual(self.post(OPS, "/plans", {"day": 1, "slots": 3})[1]["plan"]["upgrades"], [])


class Freezes(Base):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0"):
            self.post(FEED, "/releases", {"package": "libz", "version": version, "day": 0})
        self.post(FEED, "/advisories", adv("A1", "plain", "libz", None, "1.1.0"))
        for d in ("d1", "d3"):
            self.post(SCANNER, f"/deployments/{d}/scans", {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}]})

    def freeze(self, dep, start, until, day=0, token=OPS, key=None):
        return self.post(token, "/freezes", {"deployment_id": dep, "from": start, "until": until, "day": day}, key)

    def test_answer_and_callers(self):
        body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
        self.assertEqual(self.freeze("d1", 1, 3, token="tok-t1"), (201, {"freeze": body}))
        self.assertEqual(self.freeze("d1", 1, 3, token=OPS)[0], 201)
        self.assertEqual(self.freeze("d1", 1, 3, token=FEED)[0], 403)
        self.assertEqual(self.freeze("d1", 1, 3, token=SCANNER)[0], 403)
        self.assertEqual(self.freeze("d1", 1, 3, token="nope")[0], 401)
        self.assertEqual(self.freeze("d1", 1, 3, token="tok-t2")[1]["error"]["code"], "not_found")
        self.assertEqual(self.freeze("zz", 1, 3, token="tok-t1")[1]["error"]["code"], "not_found")
        self.assertEqual(self.freeze("zz", 1, 3)[0], 404)
        self.assertEqual(self.freeze("d2", 1, 3, token="tok-t2")[0], 201)

    def test_validation_and_order_of_checks(self):
        self.assertEqual(self.freeze("d1", 4, 3)[0], 422)             # until before from
        self.assertEqual(self.freeze("d1", 2, 5, day=3)[0], 422)      # from before day
        self.assertEqual(self.freeze("d1", 3, 3, day=3)[0], 201)      # equal bounds are fine
        self.assertEqual(self.freeze("d1", -1, 3)[0], 422)
        self.assertEqual(self.freeze("d1", True, 3)[0], 422)
        self.assertEqual(self.post(OPS, "/freezes", {"deployment_id": "d1", "from": 1, "day": 0})[0], 422)
        self.assertEqual(self.post(OPS, "/freezes", {"deployment_id": "d1", "from": 5, "until": 6, "day": 0,
                                                     "x": 1})[0], 422)
        # a foreign deployment is 404 only once the body is valid and the day is not stale
        self.assertEqual(self.freeze("d1", 9, 12, day=8, token="tok-t2")[1]["error"]["code"], "not_found")
        self.assertEqual(self.freeze("d1", 9, 12, day=2, token="tok-t2")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.freeze("d1", 4, 3, day=9, token="tok-t2")[0], 422)

    def test_idempotency_is_scoped_to_the_caller(self):
        first = self.freeze("d1", 2, 3, token="tok-t1", key="f1")
        self.assertEqual(self.freeze("d1", 2, 3, token="tok-t1", key="f1"), first)
        self.assertEqual(self.freeze("d1", 2, 4, token="tok-t1", key="f1")[1]["error"]["code"],
                         "idempotency_key_reuse")
        self.assertEqual(self.freeze("d1", 2, 3, token=OPS, key="f1")[0], 201)     # another caller's key

    def test_a_frozen_deployment_is_not_planned_on_its_frozen_days(self):
        self.assertEqual(self.freeze("d1", 7, 7)[0], 201)                # d1 is in its window on day 7
        upgrades = self.post(OPS, "/plans", {"day": 7, "slots": 5})[1]["plan"]["upgrades"]
        self.assertEqual([u["deployment_id"] for u in upgrades], ["d3"])
        self.assertEqual(self.freeze("d3", 8, 10, day=7)[0], 201)
        self.assertEqual(self.post(OPS, "/plans", {"day": 8, "slots": 5})[1]["plan"]["upgrades"], [])
        self.assertEqual(self.post(OPS, "/plans", {"day": 11, "slots": 5})[1]["plan"]["upgrades"][0]["deployment_id"], "d3")
        # the first freeze ended on day 7: d1 is open again in its next window (day 14)
        self.assertEqual([u["deployment_id"] for u in
                          self.post(OPS, "/plans", {"day": 14, "slots": 5})[1]["plan"]["upgrades"]], ["d1", "d3"])


class SharedSlots(Base):
    def test_upgrades_to_one_version_share_a_slot(self):
        for version in ("1.0-1", "1.0-2", "1.1-1"):
            self.post(FEED, "/releases", {"ecosystem": "crane", "package": "libq", "version": version, "day": 0})
        self.post(FEED, "/advisories", adv("A1", "crane", "libq", None, "1.0-2"))
        for d in ("d1", "d2", "d3"):
            self.post(SCANNER, f"/deployments/{d}/scans", {"day": 0, "packages": [
                {"ecosystem": "crane", "package": "libq", "version": "1.0-1"}]})
        plan = self.post(OPS, "/plans", {"day": 0, "slots": 1})[1]["plan"]
        # whichever planner runs, one slot buys one version of the package for any deployments
        self.assertTrue(plan["upgrades"])
        self.assertEqual(len({(u["ecosystem"], u["package"], u["version"]) for u in plan["upgrades"]}), 1)

    def test_plain_upgrades_take_a_slot_each(self):
        for version in ("1.0.0", "1.1.0"):
            self.post(FEED, "/releases", {"package": "libz", "version": version, "day": 0})
        self.post(FEED, "/advisories", adv("A1", "plain", "libz", None, "1.1.0"))
        for d in ("d1", "d2", "d3"):
            self.post(SCANNER, f"/deployments/{d}/scans", {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}]})
        plan = self.post(OPS, "/plans", {"day": 0, "slots": 2})[1]["plan"]
        self.assertEqual(len(plan["upgrades"]), 2)

    def test_an_upgrade_names_the_release_as_released(self):
        self.post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0})
        self.post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
        self.post(FEED, "/advisories", adv("A1", "heron", "libz", None, "2.0"))
        self.post(SCANNER, "/deployments/d3/scans", {"day": 0, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]})
        upgrades = self.post(OPS, "/plans", {"day": 0, "slots": 1})[1]["plan"]["upgrades"]
        self.assertEqual(upgrades, [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz",
                                     "version": "2.0"}])


class Stage1Import(Base):
    @classmethod
    def load(cls):
        with open(FIXTURE, encoding="utf-8") as handle:
            return json.load(handle)

    def test_a_stage1_export_is_imported_and_the_quarter_continues(self):
        fixture = self.load()
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        for want, path in zip(fixture["after"], ("/summary", "/exposures", "/deployments/d1", "/deployments/d2")):
            status, body = self.get(OPS, path)
            self.assertEqual(status, want[0])
            self.assertEqual(body["day"] if path == "/summary" else None, want[1].get("day"))
        summary = self.get(OPS, "/summary")[1]
        self.assertEqual(summary, fixture["after"][0][1])
        rows = self.get(OPS, "/exposures")[1]["exposures"]
        self.assertTrue(rows and all(r["ecosystem"] == "plain" for r in rows))
        packages = self.get(OPS, "/deployments/d1")[1]["deployment"]["packages"]
        self.assertEqual(packages, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

    def test_responses_completed_before_the_export_are_repeated_exactly(self):
        fixture = self.load()
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        tokens = {"feed-token": "feed-2"}                      # the feed's token was replaced
        for call in fixture["calls"]:
            status, text = self.raw(tokens.get(call["token"], call["token"]), call["path"], call["body"], call["key"])
            self.assertEqual((status, text), (call["status"], call["response"]), call["key"])
        # a different body under an old key is still a reuse
        status, body = self.raw("feed-2", "/releases", {"package": "libz", "version": "9.9.9", "day": 9}, "r1")
        self.assertEqual(json.loads(body)["error"]["code"], "idempotency_key_reuse")
        # the old tokens are not valid and the held ones stay taken
        self.assertEqual(self.raw("feed-token", "/releases", {"package": "libz", "version": "9.9.9", "day": 9}, "n1")[0], 401)
        self.assertEqual(self.post(OPS, "/tokens", {"role": "scanner", "token": "feed-token", "day": 9})[1]["error"]["code"],
                         "token_taken")
        self.assertEqual(self.post(OPS, "/plans", {"day": 7, "slots": 1})[1]["error"]["code"], "already_planned")

    def raw(self, token, path, body, key):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        conn.request("POST", path, json.dumps(body), {"Authorization": "Bearer " + token, "Idempotency-Key": key})
        resp = conn.getresponse()
        text = resp.read().decode()
        conn.close()
        return resp.status, text

    def test_after_the_import_stage2_requests_work(self):
        fixture = self.load()
        self.assertEqual(self.srv.call("POST", "/_test/import", fixture["document"])[0], 204)
        self.assertEqual(self.post("feed-2", "/releases", {"ecosystem": "wren", "package": "libz",
                                                           "version": "1.0.0-rc.1", "day": 10})[0], 201)
        self.assertEqual(self.post(SCANNER, "/deployments/d3/scans", {"day": 10, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1"},
            {"package": "libz", "version": "1.0.0"}]})[0], 200)
        self.assertEqual(self.post("feed-2", "/yanks", {"package": "libz", "version": "1.2.0", "day": 10})[0], 200)
        self.assertEqual(self.post(OPS, "/freezes", {"deployment_id": "d1", "from": 12, "until": 13, "day": 10})[0], 201)
        # an exposure that exists since the old service: opened on day 0, version kept
        rows = {(r["deployment_id"], r["advisory_id"]): r for r in self.get(OPS, "/exposures")[1]["exposures"]}
        self.assertEqual(rows[("d1", "A1")]["opened_day"], 0)
        # the new state exports as stage 2 and imports again
        _, doc = self.srv.call("GET", "/_test/export")
        self.assertEqual(doc["version"], 2)
        before = [self.get(OPS, p) for p in ("/summary", "/exposures", "/deployments/d3")]
        self.assertEqual(self.srv.call("POST", "/_test/reset", RESET)[0], 204)
        self.assertEqual(self.srv.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual([self.get(OPS, p) for p in ("/summary", "/exposures", "/deployments/d3")], before)
        self.srv.kill()
        self.srv.start()
        self.assertEqual([self.get(OPS, p) for p in ("/summary", "/exposures", "/deployments/d3")], before)

    def test_a_tampered_stage1_document_is_refused(self):
        fixture = self.load()
        before = self.get(OPS, "/summary")
        bad = json.loads(json.dumps(fixture["document"]))
        bad["highest_day"] = 99
        self.assertEqual(self.srv.call("POST", "/_test/import", bad)[0], 422)
        bad = json.loads(json.dumps(fixture["document"]))
        bad["events"][0]["package"] = "other"
        self.assertEqual(self.srv.call("POST", "/_test/import", bad)[0], 422)
        bad = json.loads(json.dumps(fixture["document"]))
        bad["version"] = 3
        self.assertEqual(self.srv.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.get(OPS, "/summary"), before)


@unittest.skipUnless(os.path.exists(os.path.join(ROOT, "dashboard.py")), "no dashboard module")
class DashboardRoute(Base):
    def test_the_page_is_served_without_a_token_and_loads_nothing_elsewhere(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        conn.request("GET", "/dashboard")
        resp = conn.getresponse()
        page = resp.read().decode()
        self.assertEqual(resp.status, 200)
        self.assertTrue(resp.getheader("Content-Type", "").startswith("text/html"))
        self.assertIn("default-src 'none'", resp.getheader("Content-Security-Policy", ""))
        self.assertIn("dashboard-token", page)
        for marker in ("http://", "https://", "//cdn"):
            self.assertNotIn(marker, page.replace("http://www.w3.org", ""))
        conn.close()
        self.assertEqual(self.srv.call("POST", "/dashboard", {})[0], 405)


if __name__ == "__main__":
    unittest.main()
