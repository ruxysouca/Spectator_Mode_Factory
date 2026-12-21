"""Dashboard checks (spec stage 2, "Dashboard").

Run from stage-2/:  python -m unittest test_dashboard
The browser checks need Playwright with Chromium and are skipped without it. They run the
page against a small stand-in for GET /summary and GET /exposures.
"""
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import dashboard

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

OPS, TEAM = "ops-token", "team-token"
ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def exposure(deployment, advisory, ecosystem, version="1.0.0", due=30, exploited=False,
             overdue=False):
    return {"deployment_id": deployment, "advisory_id": advisory, "ecosystem": ecosystem,
            "package": "libz", "version": version, "opened_day": 0, "fix_by": due,
            "exploited": exploited, "overdue": overdue}


FLEET = [exposure("d1", "A1", "wren", "1.0.0+exp.7", exploited=True, overdue=True),
         exposure("d1", "A2", "heron", "1!0.3", due=4, overdue=True),
         exposure("d2", "A3", "crane", "2:0.9~rc1-1", due=187)]


class StandIn(BaseHTTPRequestHandler):
    exposures = FLEET
    day = 12

    def log_message(self, *args):
        pass

    def send(self, status, body, kind="application/json"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/dashboard":
            return self.send(200, dashboard.page(), "text/html; charset=utf-8")
        bearer = self.headers.get("Authorization", "")
        if bearer == f"Bearer {TEAM}" and url.path == "/summary":
            return self.send(403, "{}")
        if bearer != f"Bearer {OPS}":
            return self.send(401, "{}")
        cls = type(self)
        if url.path == "/summary":
            return self.send(200, json.dumps({
                "day": cls.day, "open_exposures": len(cls.exposures),
                "overdue": sum(e["overdue"] for e in cls.exposures),
                "exploited_open": sum(e["exploited"] for e in cls.exposures),
                "risk": 187400}))
        wanted = parse_qs(url.query).get("ecosystem", [""])[0]
        limit = int(parse_qs(url.query).get("limit", ["100"])[0])
        rows = [e for e in cls.exposures if wanted in ("", e["ecosystem"])]
        return self.send(200, json.dumps({"exposures": rows[:limit],
                                          "has_more": len(rows) > limit}))


class Document(unittest.TestCase):
    def test_every_test_id_is_in_the_page(self):
        page = dashboard.page()
        for name in ("dashboard-token", "dashboard-open", "dashboard-refresh",
                     "dashboard-error", "summary-day", "summary-open-exposures",
                     "summary-overdue", "summary-exploited-open", "summary-risk",
                     "exposures-ecosystem", "exposures"):
            self.assertIn(f'data-testid="{name}"', page)

    def test_the_select_offers_every_ecosystem(self):
        options = re.findall(r'<option value="([^"]*)"', dashboard.page())
        self.assertEqual(options, ["", *ECOSYSTEMS])

    def test_nothing_is_loaded_from_elsewhere(self):
        page = dashboard.page()
        self.assertNotRegex(page, r"(?i)(https?:)?//[a-z0-9-]+\.[a-z]{2,}")
        self.assertNotRegex(page, r"(?i)<(script|img|iframe)[^>]+src=|@import|url\(")


@unittest.skipIf(sync_playwright is None, "Playwright is not installed")
class Browser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        StandIn.exposures, StandIn.day = FLEET, 12
        self.page = self.browser.new_page()
        self.requests, self.errors = [], []
        self.page.on("request", lambda request: self.requests.append(request.url))
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.goto(f"{self.base}/dashboard")

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])
        outside = [u for u in self.requests
                   if not u.startswith(self.base) and not u.startswith("data:")]
        self.assertEqual(outside, [])

    def by(self, testid):
        return self.page.get_by_test_id(testid)

    def open(self, token=OPS):
        self.by("dashboard-token").fill(token)
        self.by("dashboard-open").click()

    def fleet_is_hidden(self):
        for name in ("summary-day", "summary-risk", "exposures"):
            expect(self.by(name)).to_be_hidden()
        self.assertEqual(self.page.locator('[data-testid^="exposure-"]').count(), 0)

    def rows(self):
        return self.page.eval_on_selector(
            '[data-testid="exposures"]', "box => [...box.children].map(c => c.dataset.testid)")

    def test_nothing_of_the_fleet_shows_before_opening(self):
        self.fleet_is_hidden()
        expect(self.by("dashboard-error")).to_be_hidden()

    def test_opening_shows_the_summary_and_rows_in_order(self):
        self.open()
        for name, value in (("day", "12"), ("open-exposures", "3"), ("overdue", "2"),
                            ("exploited-open", "1"), ("risk", "187400")):
            expect(self.by(f"summary-{name}")).to_have_text(value)
        expect(self.by("dashboard-error")).to_be_hidden()
        self.assertEqual(self.rows(), ["exposure-d1/A1", "exposure-d1/A2", "exposure-d2/A3"])
        for row, package, version, due, state in (
                ("d1/A1", "wren libz", "1.0.0+exp.7", "30", "exploited"),
                ("d1/A2", "heron libz", "1!0.3", "4", "overdue"),
                ("d2/A3", "crane libz", "2:0.9~rc1-1", "187", "open")):
            for part, text in (("package", package), ("version", version), ("due", due),
                               ("state", state)):
                self.assertEqual(self.by(f"exposure-{row}-{part}").inner_text(), text)

    def test_a_token_that_is_not_ops_shows_only_an_error(self):
        for token in (TEAM, "nobody", "", "snow \u2603"):
            with self.subTest(token=token):
                self.open(token)
                expect(self.by("dashboard-error")).to_be_visible()
                expect(self.by("dashboard-error")).to_contain_text("not the ops token")
                self.fleet_is_hidden()

    def test_a_wrong_token_clears_an_open_fleet(self):
        self.open()
        expect(self.by("summary-day")).to_be_visible()
        self.open("nobody")
        expect(self.by("dashboard-error")).to_be_visible()
        self.fleet_is_hidden()

    def test_the_filter_and_refresh(self):
        self.open()
        self.by("exposures-ecosystem").select_option("heron")
        expect(self.by("exposure-d1/A2")).to_be_visible()
        expect(self.by("exposure-d1/A1")).to_have_count(0)
        StandIn.exposures = [*FLEET, exposure("d3", "A4", "heron")]
        StandIn.day = 13
        self.by("dashboard-token").fill("typed but not opened")
        self.by("dashboard-refresh").click()
        expect(self.by("summary-day")).to_have_text("13")
        self.assertEqual(self.rows(), ["exposure-d1/A2", "exposure-d3/A4"])
        expect(self.by("exposures-ecosystem")).to_have_value("heron")
        self.by("exposures-ecosystem").select_option("plain")
        expect(self.page.get_by_text("No open exposures in plain.")).to_be_visible()
        self.assertEqual(self.rows(), [])
        self.by("exposures-ecosystem").select_option("")
        expect(self.by("exposure-d3/A4")).to_be_visible()

    def test_only_the_first_fifty_rows(self):
        StandIn.exposures = [exposure(f"d{i:03}", "A1", "plain") for i in range(75)]
        self.open()
        expect(self.by("summary-open-exposures")).to_have_text("75")
        self.assertEqual(self.rows(), [f"exposure-d{i:03}/A1" for i in range(50)])
        expect(self.page.get_by_text("there are more")).to_be_visible()

    def test_a_narrow_screen_does_not_scroll_sideways(self):
        StandIn.exposures = [exposure("d" * 64, "A" * 64, "crane", "1." * 31 + "1-1")]
        self.page.set_viewport_size({"width": 360, "height": 740})
        self.open()
        expect(self.by("summary-day")).to_be_visible()
        self.assertLessEqual(
            self.page.evaluate("document.documentElement.scrollWidth"), 360)


if __name__ == "__main__":
    unittest.main()
