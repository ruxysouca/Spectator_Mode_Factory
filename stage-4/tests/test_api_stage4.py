"""Stage 4 over the service in process: amendments, withdrawals, exploit flags with `since`,
late scans, `known` reads, acceptances, error order and codes, retries, restart and transfer.

Run from stage-4:  python -m unittest tests.test_api_stage4
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from service import Service  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
RESET = {
    "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.open()
        self.call("POST", "/_test/reset", RESET)
        self.n = 0

    def open(self):
        self.service = Service(self.dir)

    def tearDown(self):
        self.service.store.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, method, path, body=None, token=None, key=None, raw=None):
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, out = self.service.handle(method, path, "Bearer " + token if token else None,
                                          key, data)
        return status, (json.loads(out) if out else None)

    def post(self, path, body, token=OPS, key=None):
        if key is None:
            self.n += 1
            key = f"key{self.n}"
        return self.call("POST", path, body, token, key)

    def get(self, path, token=OPS):
        return self.call("GET", path, None, token)

    def ok(self, status_and_body, want):
        self.assertEqual(status_and_body[0], want, status_and_body[1])
        return status_and_body[1]

    def error(self, status_and_body, status, code):
        self.assertEqual((status_and_body[0], status_and_body[1]["error"]["code"]), (status, code))

    def libz(self, severity=50):
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.ok(self.post("/releases", {"package": "libz", "version": v, "day": 0}, FEED), 201)
        self.ok(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": severity,
            "likelihood": 10, "day": 0}, FEED), 201)

    def scan(self, dep, version, day, token=SCANNER):
        return self.post(f"/deployments/{dep}/scans", {
            "day": day, "packages": [{"package": "libz", "version": version}]}, token)

    def rows(self, query=""):
        return self.ok(self.get("/exposures?limit=500" + query), 200)["exposures"]


class Amendments(Base):
    def test_an_amendment_changes_ranges_and_severity_and_the_record_says_so(self):
        self.libz()
        self.ok(self.scan("d1", "1.1.0", 2), 200)
        self.assertEqual(self.rows(), [])
        got = self.ok(self.post("/advisories/A1/amendments", {
            "day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 95}, FEED), 200)
        advisory = got["advisory"]
        self.assertEqual((advisory["ranges"], advisory["severity"], advisory["amended_day"],
                          advisory["withdrawn_day"]),
                         ([{"introduced": None, "fixed": "1.2.0"}], 95, 3, None))
        row = self.rows()[0]
        self.assertEqual((row["deployment_id"], row["opened_day"], row["fix_by"]), ("d1", 3, 10))
        # an amendment shifts the fix-by day of exposures already open, for every day read
        self.ok(self.post("/advisories/A1/amendments", {"day": 5, "severity": 10}, FEED), 200)
        self.assertEqual(self.rows()[0]["fix_by"], 183)
        self.assertEqual(self.rows("&as_of=4")[0]["fix_by"], 10)
        self.assertEqual(self.get("/advisories/A1")[1]["advisory"]["severity"], 10)

    def test_an_amendment_needs_one_of_ranges_and_severity(self):
        self.libz()
        for body in ({"day": 3}, {"day": 3, "severity": 101}, {"day": 3, "ranges": []},
                     {"day": 3, "ranges": [{"introduced": "1.2.0", "fixed": "1.1.0"}]},
                     {"day": 3, "severity": 5, "extra": 1}, {"severity": 5}):
            self.error(self.post("/advisories/A1/amendments", body, FEED), 422, "validation_failed")
        self.error(self.post("/advisories/NOPE/amendments", {"day": 3}, FEED), 404, "not_found")

    def test_a_withdrawal_ends_every_exposure_and_blocks_later_changes(self):
        self.libz()
        self.ok(self.scan("d1", "1.0.0", 1), 200)
        self.ok(self.scan("d2", "1.0.0", 1), 200)
        self.assertEqual(len(self.rows()), 2)
        got = self.ok(self.post("/advisories/A1/withdrawal", {"day": 4}, FEED), 200)
        self.assertEqual(got["advisory"]["withdrawn_day"], 4)
        self.assertEqual(self.rows(), [])
        self.assertEqual(len(self.rows("&as_of=3")), 2)
        self.assertEqual(self.get("/summary")[1]["open_exposures"], 0)
        self.assertEqual(self.get("/summary?as_of=3")[1]["open_exposures"], 2)
        for path, body in (("withdrawal", {"day": 5}), ("amendments", {"day": 5, "severity": 1}),
                           ("exploited", {"day": 5})):
            self.error(self.post(f"/advisories/A1/{path}", body, FEED), 409, "withdrawn")
        # a scan after the withdrawal opens nothing
        self.ok(self.scan("d3", "1.0.0", 6), 200)
        self.assertEqual(self.rows(), [])

    def test_only_the_feed_may_amend_or_withdraw(self):
        self.libz()
        for path in ("amendments", "withdrawal"):
            self.error(self.post(f"/advisories/A1/{path}", {"day": 3}, OPS), 403, "forbidden")
            self.error(self.post(f"/advisories/A1/{path}", {"day": 3}, None), 401, "unauthenticated")

    def test_retries_return_the_first_response(self):
        self.libz()
        first = self.post("/advisories/A1/amendments", {"day": 3, "severity": 80}, FEED, key="same")
        self.assertEqual(self.post("/advisories/A1/amendments", {"day": 3, "severity": 80}, FEED,
                                   key="same"), first)
        self.error(self.post("/advisories/A1/amendments", {"day": 3, "severity": 81}, FEED,
                             key="same"), 409, "idempotency_key_reuse")
        self.ok(self.post("/advisories/A1/withdrawal", {"day": 6}, FEED, key="w"), 200)
        again = self.post("/advisories/A1/withdrawal", {"day": 6}, FEED, key="w")
        self.assertEqual(again[0], 200)
        self.error(self.post("/advisories/A1/amendments", {"day": 3, "severity": 80}, FEED,
                             key="same2"), 409, "stale_time")


class Flags(Base):
    def test_since_dates_the_exploit_back(self):
        self.libz()
        self.ok(self.scan("d1", "1.0.0", 2), 200)
        self.ok(self.post("/releases", {"package": "other", "version": "1.0.0", "day": 10}, FEED), 201)
        got = self.ok(self.post("/advisories/A1/exploited", {"day": 10, "since": 4}, FEED), 200)
        self.assertEqual(got["advisory"]["exploited_day"], 4)
        self.assertEqual([r["exploited"] for r in self.rows("&as_of=3")], [False])
        self.assertEqual([r["exploited"] for r in self.rows("&as_of=4")], [True])
        self.assertEqual(self.get("/summary?as_of=3")[1]["risk"], 3 * 50)
        self.assertEqual(self.get("/summary?as_of=4")[1]["risk"], 3 * 50 * 10)

    def test_since_is_checked(self):
        self.libz()
        self.ok(self.post("/releases", {"package": "x", "version": "1.0.0", "day": 5}, FEED), 201)
        for since in (-1, 11, "3", 3.0, True, None):
            self.error(self.post("/advisories/A1/exploited", {"day": 10, "since": since}, FEED),
                       422, "validation_failed")
        self.assertEqual(self.ok(self.post("/advisories/A1/exploited", {"day": 10, "since": 10}, FEED),
                                 200)["advisory"]["exploited_day"], 10)
        self.error(self.post("/advisories/A1/exploited", {"day": 10}, FEED), 409, "already_exploited")

    def test_before_publication(self):
        self.ok(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED), 201)
        self.ok(self.post("/advisories", {
            "advisory_id": "A9", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
            "severity": 50, "likelihood": 10, "day": 8}, FEED), 201)
        self.error(self.post("/advisories/A9/exploited", {"day": 9, "since": 7}, FEED), 409,
                   "before_publication")
        self.ok(self.post("/advisories/A9/exploited", {"day": 9, "since": 8}, FEED), 200)
        # before_publication outranks already_exploited
        self.error(self.post("/advisories/A9/exploited", {"day": 9, "since": 1}, FEED), 409,
                   "before_publication")


class LateScans(Base):
    def test_a_late_scan_rewrites_the_days_it_covers(self):
        self.libz()
        self.ok(self.post("/releases", {"package": "q", "version": "1.0.0", "day": 20}, FEED), 201)
        self.ok(self.scan("d3", "1.0.0", 6), 200)
        got = self.ok(self.scan("d1", "1.0.0", 7), 200)
        self.assertEqual(got["deployment"]["last_scan_day"], 7)
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"])
                          for r in self.rows("&deployment_id=d1")], [("d1", 7, 97)])
        self.assertEqual([r["deployment_id"] for r in self.rows("&as_of=7")], ["d1", "d3"])
        self.assertEqual([r["deployment_id"] for r in self.rows("&as_of=6")], ["d3"])
        self.assertEqual(self.get("/summary?as_of=5")[1]["open_exposures"], 0)
        self.assertEqual(self.get("/summary?as_of=6")[1]["open_exposures"], 1)
        self.assertEqual(self.get("/summary?as_of=7")[1]["open_exposures"], 2)

    def test_how_far_back_a_scan_may_be(self):
        self.libz()
        self.ok(self.post("/releases", {"package": "q", "version": "1.0.0", "day": 20}, FEED), 201)
        self.ok(self.scan("d1", "1.0.0", 6), 200)                     # 14 days behind: allowed
        self.error(self.scan("d2", "1.0.0", 5), 409, "stale_time")
        self.ok(self.scan("d2", "1.0.0", 20), 200)                    # not late at all
        self.error(self.post("/deployments/d1/changes", {"day": 19, "criticality": 2}), 409,
                   "stale_time")

    def test_a_late_scan_changes_a_deployment_only_until_its_next_scan(self):
        self.libz()
        self.ok(self.post("/releases", {"package": "q", "version": "1.0.0", "day": 12}, FEED), 201)
        self.ok(self.scan("d1", "1.3.0", 10), 200)
        self.ok(self.scan("d1", "1.0.0", 8), 200)                     # 2 days late
        dep = self.get("/deployments/d1")[1]["deployment"]
        self.assertEqual((dep["packages"][0]["version"], dep["last_scan_day"]), ("1.3.0", 10))
        self.assertEqual([r["opened_day"] for r in self.rows("&as_of=9")], [8])
        self.assertEqual(self.rows("&as_of=10"), [])
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.get("/deployments/d1?as_of=9")[1]["deployment"]["packages"][0]["version"],
                         "1.0.0")
        self.assertEqual(self.get("/deployments/d1?as_of=7")[1]["deployment"]["last_scan_day"], None)

    def test_the_second_of_two_scans_on_the_same_day_wins(self):
        self.libz()
        self.ok(self.post("/releases", {"package": "q", "version": "1.0.0", "day": 12}, FEED), 201)
        self.ok(self.scan("d1", "1.0.0", 10), 200)
        self.ok(self.scan("d1", "1.2.0", 10), 200)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.get("/deployments/d1?as_of=10")[1]["deployment"]["packages"][0]["version"],
                         "1.2.0")


class Known(Base):
    def setUp(self):
        super().setUp()
        self.libz()
        self.ok(self.post("/releases", {"package": "q", "version": "1.0.0", "day": 3}, FEED), 201)
        self.ok(self.scan("d3", "1.0.0", 3), 200)
        self.ok(self.post("/releases", {"package": "q", "version": "1.1.0", "day": 12}, FEED), 201)
        self.ok(self.scan("d1", "1.0.0", 5), 200)                       # late: arrives on day 12
        self.ok(self.post("/advisories/A1/exploited", {"day": 14, "since": 6}, FEED), 200)

    def test_known_shows_what_the_service_knew_then(self):
        self.assertEqual([r["deployment_id"] for r in self.rows("&as_of=8&known=8")], ["d3"])
        # the scan dated day 5 reached the service on day 12: known 11 does not have it
        self.assertEqual([r["deployment_id"] for r in self.rows("&as_of=8&known=11")], ["d3"])
        self.assertEqual([r["deployment_id"] for r in self.rows("&as_of=8&known=12")], ["d1", "d3"])
        self.assertEqual(self.get("/summary?as_of=8&known=11")[1]["open_exposures"], 1)
        self.assertEqual(self.get("/summary?as_of=8&known=12")[1]["open_exposures"], 2)
        self.assertEqual(self.get("/summary?as_of=8")[1]["open_exposures"], 2)
        # the exploit flag was sent on day 14, dated day 6
        self.assertEqual({r["exploited"] for r in self.rows("&as_of=8&known=13")}, {False})
        self.assertEqual({r["exploited"] for r in self.rows("&as_of=8&known=14")}, {True})
        self.assertEqual(self.get("/summary?as_of=8&known=13")[1]["exploited_open"], 0)
        self.assertEqual(self.get("/summary?as_of=8&known=14")[1]["exploited_open"], 2)

    def test_known_is_checked_after_as_of(self):
        for query in ("known=5", "as_of=8&known=7", "as_of=8&known=15", "as_of=8&known=x",
                      "as_of=8&known=-1", "as_of=8&known="):
            for route in ("/summary", "/exposures"):
                self.assertEqual(self.get(f"{route}?{query}")[0], 422, (route, query))
        self.assertEqual(self.get("/summary?as_of=99&known=5")[0], 422)
        self.assertEqual(self.get("/summary?as_of=8&known=14")[0], 200)
        self.assertEqual(self.get("/exposures?limit=0&as_of=8&known=9")[0], 422)

    def test_known_reads_are_stable_when_more_arrives(self):
        before = (self.rows("&as_of=8&known=11"), self.get("/summary?as_of=8&known=11")[1])
        self.ok(self.scan("d2", "1.0.0", 7), 200)                      # late again, day 14
        self.assertEqual((self.rows("&as_of=8&known=11"), self.get("/summary?as_of=8&known=11")[1]),
                         before)
        self.assertEqual([r["deployment_id"] for r in self.rows("&as_of=8&known=14")],
                         ["d1", "d2", "d3"])


class Acceptances(Base):
    def setUp(self):
        super().setUp()
        self.libz()
        self.ok(self.scan("d1", "1.0.0", 2), 200)
        self.ok(self.scan("d3", "1.0.0", 2), 200)

    def accept(self, token=OPS, **body):
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5, **body}
        return self.post("/acceptances", body, token)

    def test_an_accepted_exposure_weighs_nothing_and_is_never_overdue(self):
        got = self.ok(self.accept(), 201)
        self.assertEqual(got["acceptance"], {"deployment_id": "d1", "advisory_id": "A1",
                                             "from": 5, "until": 20})
        row = self.rows("&deployment_id=d1")[0]
        self.assertEqual((row["accepted_until"], row["overdue"]), (20, False))
        self.assertEqual(self.get("/summary")[1]["risk"], 50)                   # d3 only
        self.assertEqual(self.get("/summary")[1]["open_exposures"], 2)
        self.assertEqual(self.get("/summary?as_of=4")[1]["risk"], 150 + 50)
        # past its end the exposure counts again, and may be overdue
        self.ok(self.post("/releases", {"package": "x", "version": "1.0.0", "day": 100}, FEED), 201)
        late = self.rows("&deployment_id=d1")[0]
        self.assertEqual((late["accepted_until"], late["overdue"]), (None, True))
        self.assertEqual(self.rows("&deployment_id=d1&as_of=20")[0]["accepted_until"], 20)
        self.assertEqual(self.rows("&deployment_id=d1&as_of=21")[0]["accepted_until"], None)

    def test_the_highest_until_covering_the_day_is_shown(self):
        self.ok(self.accept(until=10), 201)
        self.ok(self.accept(until=30, day=8), 201)
        self.ok(self.accept(until=12, day=9), 201)
        shown = {d: self.rows(f"&deployment_id=d1&as_of={d}")[0]["accepted_until"]
                 for d in (4, 5, 7, 8, 9)}
        self.assertEqual(shown, {4: None, 5: 10, 7: 10, 8: 30, 9: 30})

    def test_who_may_accept_what(self):
        self.error(self.post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                              "until": 9, "day": 5}, "tok-t2"), 404, "not_found")
        self.ok(self.accept(token="tok-t1"), 201)
        self.error(self.accept(token=FEED), 403, "forbidden")
        self.error(self.accept(deployment_id="nope"), 404, "not_found")
        self.error(self.accept(advisory_id="NOPE"), 409, "not_exposed")
        self.error(self.accept(deployment_id="d2"), 409, "not_exposed")

    def test_body_and_order_of_checks(self):
        for body in ({"until": 4}, {"until": "9"}, {"until": 20, "extra": 1},
                     {"deployment_id": 1}, {"day": -1}):
            self.error(self.accept(**body), 422, "validation_failed")
        self.error(self.post("/acceptances", {"deployment_id": "d1"}, OPS), 422, "validation_failed")
        self.ok(self.post("/releases", {"package": "x", "version": "1.0.0", "day": 9}, FEED), 201)
        self.error(self.accept(day=5), 409, "stale_time")
        # a 404 is only reached after the stale check, a stale check after the body
        self.error(self.accept(deployment_id="nope", day=5), 409, "stale_time")
        self.error(self.accept(deployment_id="nope", day=9), 404, "not_found")

    def test_an_acceptance_is_idempotent_and_survives_a_restart(self):
        first = self.post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20,
                                           "day": 5}, OPS, key="acc")
        before = (self.get("/summary")[1], self.rows())
        self.service.store.db.close()
        self.open()
        self.assertEqual((self.get("/summary")[1], self.rows()), before)
        self.assertEqual(self.post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                                    "until": 20, "day": 5}, OPS, key="acc"), first)

    def test_an_acceptance_stays_with_the_pair_through_a_reopening(self):
        self.ok(self.accept(until=50), 201)
        self.ok(self.scan("d1", "1.3.0", 6), 200)
        self.assertEqual(self.rows("&deployment_id=d1"), [])
        self.ok(self.scan("d1", "1.0.0", 8), 200)
        row = self.rows("&deployment_id=d1")[0]
        self.assertEqual((row["opened_day"], row["accepted_until"]), (8, 50))

    def test_plans_skip_what_is_accepted(self):
        self.ok(self.accept(), 201)
        self.ok(self.accept(deployment_id="d3", until=5, day=5), 201)
        plan = self.ok(self.post("/plans", {"day": 6, "slots": 5}), 201)["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d3"])
        # a day after an acceptance ran out, it is a candidate again
        again = self.ok(self.post("/plans", {"day": 21, "slots": 5}), 201)["plan"]
        self.assertEqual(sorted(u["deployment_id"] for u in again["upgrades"]), ["d1", "d3"])

    def test_a_plan_with_slots_to_spare_may_leave_an_accepted_exposure_open(self):
        self.ok(self.accept(), 201)
        self.ok(self.accept(deployment_id="d3"), 201)
        plan = self.ok(self.post("/plans", {"day": 6, "slots": 5}), 201)["plan"]
        self.assertEqual(plan["upgrades"], [])


class Transfer(Base):
    def test_a_v4_export_round_trips_with_its_history(self):
        self.libz()
        self.ok(self.post("/releases", {"package": "q", "version": "1.0.0", "day": 12}, FEED), 201)
        self.ok(self.scan("d1", "1.0.0", 5), 200)
        self.ok(self.scan("d2", "1.0.0", 11), 200)
        self.ok(self.post("/advisories/A1/amendments", {"day": 12, "severity": 95}, FEED), 200)
        self.ok(self.post("/advisories/A1/exploited", {"day": 13, "since": 9}, FEED), 200)
        self.ok(self.post("/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 30,
                                           "day": 13}, OPS), 201)
        self.ok(self.scan("d3", "1.0.0", 7), 200)                       # late
        reads = ["/summary", "/exposures", "/summary?as_of=8&known=12", "/exposures?as_of=8&known=12",
                 "/exposures?as_of=11", "/summary?as_of=6", "/deployments/d1?as_of=6",
                 "/advisories/A1"]
        before = [self.get(p) for p in reads]
        status, doc = self.call("GET", "/_test/export")
        self.assertEqual((status, doc["version"]), (200, 4))
        self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)
        self.assertEqual(self.get("/summary")[1]["open_exposures"], 0)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual([self.get(p) for p in reads], before)
        self.service.store.db.close()
        self.open()
        self.assertEqual([self.get(p) for p in reads], before)

    def test_a_tampered_v4_document_is_refused(self):
        self.libz()
        self.ok(self.scan("d1", "1.0.0", 5), 200)
        _, doc = self.call("GET", "/_test/export")
        before = self.get("/summary")
        for change in ({"scan_floor": 99}, {"known_floor": -1}, {"highest_day": 3},
                       {"exposures": []}, {"version": 3}):
            bad = dict(doc, **change)
            self.assertEqual(self.call("POST", "/_test/import", bad)[0], 422, change)
        self.assertEqual(self.get("/summary"), before)


FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "stage3_export.json")


class ImportOfStage3(Base):
    """A document exported by the stage-3 service (tests/fixtures/stage3_export.json)."""

    def setUp(self):
        super().setUp()
        with open(FIXTURE, encoding="utf-8") as handle:
            self.fixture = json.load(handle)
        self.highest = self.fixture["document"]["highest_day"]
        self.ok(self.call("POST", "/_test/import", self.fixture["document"]), 204)

    def test_the_quarter_continues_as_it_was_exported(self):
        for path, status, want in self.fixture["after"]:
            got = self.get(path)
            self.assertEqual(got[0], status, path)
            if path.startswith("/exposures"):
                got[1]["exposures"] = [{k: v for k, v in r.items() if k != "accepted_until"}
                                       for r in got[1]["exposures"]]
            self.assertEqual(got[1], want, path)

    def test_responses_completed_before_the_export_are_repeated_exactly(self):
        tokens = {"feed-token": "feed-2"}
        for call in self.fixture["calls"]:
            status, out = self.service.handle(
                "POST", call["path"], "Bearer " + tokens.get(call["token"], call["token"]),
                call["key"], json.dumps(call["body"]).encode())
            self.assertEqual((status, out.decode()), (call["status"], call["response"]), call["key"])

    def test_scans_before_the_exported_day_and_known_before_it_are_refused(self):
        self.error(self.scan("d1", "1.0.0", self.highest - 1), 409, "stale_time")
        self.error(self.post("/deployments/d1/scans", {"day": self.highest - 2, "packages": []},
                             SCANNER, key="x"), 409, "stale_time")
        self.ok(self.post("/deployments/d1/scans", {"day": self.highest, "packages": []}, SCANNER), 200)
        for route in ("/summary", "/exposures"):
            self.assertEqual(self.get(f"{route}?as_of=5&known={self.highest - 1}")[0], 422, route)
            self.assertEqual(self.get(f"{route}?as_of=5&known={self.highest}")[0], 200, route)
            self.assertEqual(self.get(f"{route}?as_of=5")[0], 200, route)
        # once the quarter moves on, scans may be late by up to 14 days but not before the export
        self.ok(self.post("/releases", {"package": "x", "version": "1.0.0", "day": self.highest + 30}, FEED_2), 201)
        self.error(self.post("/deployments/d1/scans", {"day": self.highest + 15, "packages": []},
                             SCANNER, key="y"), 409, "stale_time")
        self.ok(self.post("/deployments/d1/scans", {"day": self.highest + 16, "packages": []},
                          SCANNER, key="z"), 200)

    def test_the_floors_survive_a_restart_and_a_v4_export(self):
        self.service.store.db.close()
        self.open()
        self.error(self.scan("d1", "1.0.0", self.highest - 1), 409, "stale_time")
        _, doc = self.call("GET", "/_test/export")
        self.assertEqual((doc["version"], doc["scan_floor"], doc["known_floor"]),
                         (4, self.highest, self.highest))
        self.ok(self.call("POST", "/_test/reset", RESET), 204)
        self.ok(self.call("POST", "/_test/import", doc), 204)
        self.error(self.scan("d1", "1.0.0", self.highest - 1), 409, "stale_time")
        self.assertEqual(self.get(f"/summary?as_of=5&known={self.highest - 1}")[0], 422)


FEED_2 = "feed-2"


if __name__ == "__main__":
    unittest.main()
