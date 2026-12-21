"""Stage 4 latency in process on the dense shape (not a unit test).

    python tests/bench_s4.py [days] [seed]

300 deployments x 30 packages x 100 releases, 600 advisories (180,000 open exposures), then
`days` days of scans (some late), amendments, withdrawals, backdated exploit flags,
acceptances and criticality changes; prints the slowest request of each kind and the cost of
reads of the past (`as_of`, `known`), cold and warm, of an export and of its import.
"""
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from service import Service  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
TOOK: dict = {}


def run(service, method, path, body=None, token=None, key=None, kind=None):
    started = time.monotonic()
    status, out = service.handle(method, path, "Bearer " + token if token else None, key,
                                 b"" if body is None else json.dumps(body).encode())
    took = time.monotonic() - started
    name = kind or (method + " " + path.split("?")[0].rstrip("/0123456789"))
    TOOK.setdefault(name, []).append(took)
    return status, out


def main():
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    import tempfile
    service = Service(tempfile.mkdtemp())
    teams = [f"t{i}" for i in range(20)]
    reset = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": teams[i % 20],
                              "criticality": 1 + i % 5, "windows": [i % 7]} for i in range(300)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    run(service, "POST", "/_test/reset", reset)
    n = [0]

    def post(path, body, token, kind=None):
        n[0] += 1
        status, out = run(service, "POST", path, body, token, f"k{n[0]}", kind)
        assert status in (200, 201), (path, status, out)
        return out

    packages = [f"lib{i:03}" for i in range(30)]
    build = time.monotonic()
    for p in packages:
        for m in range(100):
            post("/releases", {"package": p, "version": f"1.{m}.0", "day": 0}, FEED)
    for d in range(300):
        post(f"/deployments/d{d:03}/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.50.0"} for p in packages]}, SCANNER, "setup scan")
    for a in range(600):
        post("/advisories", {"advisory_id": f"A{a:03}", "package": packages[a % 30],
                             "ranges": [{"introduced": None, "fixed": "1.99.0"}],
                             "severity": rng.choice([20, 45, 75, 95]), "likelihood": 10,
                             "day": 0}, FEED, "setup advisory")
    print(f"built in {time.monotonic() - build:.1f}s; "
          f"{len(service.state.exp)} open exposures")
    TOOK.clear()
    for day in range(1, days + 1):
        for _ in range(10):                       # scans that move one package
            d = rng.randrange(300)
            late = rng.random() < 0.3 and day > 1
            when = max(0, day - rng.randint(1, 14)) if late else day
            run_pkgs = [{"package": p, "version": f"1.{rng.choice([50, 50, 51, 99, 100 - 1])}.0"
                         if i == 0 else "1.50.0"} for i, p in enumerate(packages)]
            post(f"/deployments/d{d:03}/scans", {"day": when, "packages": run_pkgs}, SCANNER,
                 "scan late" if late else "scan")
        a = f"A{rng.randrange(600):03}"
        out = service.state.advs[a]
        if out.withdrawn_day is None:
            post(f"/advisories/{a}/amendments", {"day": day, "severity": rng.choice([10, 50, 80])},
                 FEED, "amendment")
        a = f"A{rng.randrange(600):03}"
        adv = service.state.advs[a]
        if adv.withdrawn_day is None and adv.exploited_day is None:
            post(f"/advisories/{a}/exploited", {"day": day, "since": max(adv.published_day, day - 5)},
                 FEED, "flag")
        a = f"A{rng.randrange(600):03}"
        if rng.random() < 0.15 and service.state.advs[a].withdrawn_day is None:
            post(f"/advisories/{a}/withdrawal", {"day": day}, FEED, "withdrawal")
        d = rng.randrange(300)
        post(f"/deployments/d{d:03}/changes", {"day": day, "criticality": rng.randint(1, 5)}, OPS,
             "change")
        for _ in range(3):
            key = rng.choice(list(service.state.exp))
            post("/acceptances", {"deployment_id": key[0], "advisory_id": key[1],
                                  "until": day + 20, "day": day}, OPS, "acceptance")
    print("requests: slowest of each kind (seconds)")
    for name, times in sorted(TOOK.items()):
        print(f"  {name:28} n={len(times):4} max={max(times):.3f} mean={sum(times) / len(times):.4f}")
    TOOK.clear()
    high = service.state.hw
    for label in ("cold", "warm"):
        for query in (f"as_of={high - 3}", f"as_of={high - 10}&known={high - 3}",
                      f"as_of={high - 3}&known={high - 1}", f"as_of={high - 20}&known={high - 8}"):
            for route in ("/summary", "/exposures?limit=500&"):
                path = f"{route}?{query}" if route == "/summary" else f"{route}{query}"
                status, _ = run(service, "GET", path, token=OPS, kind=f"{label} {route[:10]} {query}")
                assert status == 200, status
    for name, times in sorted(TOOK.items()):
        print(f"  {name:60} {max(times):.3f}")
    # whole-listing walk
    started = time.monotonic()
    after, count, pages, slowest = "", 0, 0, 0.0
    while True:
        t0 = time.monotonic()
        status, out = service.handle("GET", "/exposures?limit=500" + (f"&after={after}" if after else ""),
                                     "Bearer " + OPS, None, b"")
        slowest = max(slowest, time.monotonic() - t0)
        doc = json.loads(out)
        count += len(doc["exposures"])
        pages += 1
        if not doc["has_more"]:
            break
        last = doc["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    print(f"walked {count} exposures in {pages} pages: {time.monotonic() - started:.1f}s, "
          f"slowest page {slowest:.3f}s")
    started = time.monotonic()
    document = service._export()
    print(f"export {len(document) / 1e6:.0f} MB in {time.monotonic() - started:.2f}s")
    started = time.monotonic()
    status, _ = service.handle("POST", "/_test/import", None, None, document.encode())
    print(f"import status {status} in {time.monotonic() - started:.2f}s")


if __name__ == "__main__":
    main()
