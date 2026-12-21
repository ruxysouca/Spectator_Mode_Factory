"""Cold `known` reads in process, on QA's shape (not a unit test).

    python tests/bench_known_s4.py [days] [seed] [profile]

300 deployments x 30 packages, 180 advisories (54,000 open exposures), then `days` days with
ten scans a day (30% of them late, up to 14 days), amendments, flags, withdrawals, acceptances.
Then 50 DISTINCT (as_of, known) pairs, `known` 0 to 16 days after `as_of`, each asked as
a summary, an ops listing page and a team listing page. The service handles one request at a
time (one lock), so what a client of a burst of 150 waits for is the running sum: the printout
gives each kind's mean and slowest single request and the whole burst's total.
"""
import cProfile
import json
import os
import pstats
import random
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from service import Service  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
SCANS = int(os.environ.get("SCANS", 10))           # scans a day
LATE = float(os.environ.get("LATE", 0.3))          # the share of them that are late


def build(days, seed):
    rng = random.Random(seed)
    service = Service(tempfile.mkdtemp())
    teams = [f"t{i}" for i in range(20)]
    reset = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": teams[i % 20],
                              "criticality": 1 + i % 5, "windows": [i % 7]} for i in range(300)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    service.handle("POST", "/_test/reset", None, None, json.dumps(reset).encode())
    n = [0]

    def post(path, body, token):
        n[0] += 1
        status, out = service.handle("POST", path, "Bearer " + token, f"k{n[0]}",
                                     json.dumps(body).encode())
        assert status in (200, 201), (path, status, out)

    packages = [f"lib{i:03}" for i in range(30)]
    for p in packages:
        for m in range(100):
            post("/releases", {"package": p, "version": f"1.{m}.0", "day": 0}, FEED)
    for d in range(300):
        post(f"/deployments/d{d:03}/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.50.0"} for p in packages]}, SCANNER)
    for a in range(180):
        post("/advisories", {"advisory_id": f"A{a:03}", "package": packages[a % 30],
                             "ranges": [{"introduced": None, "fixed": "1.99.0"}],
                             "severity": rng.choice([20, 45, 75, 95]), "likelihood": 10,
                             "day": 0}, FEED)
    state = service.state
    for day in range(1, days + 1):
        for _ in range(SCANS):
            d = rng.randrange(300)
            late = rng.random() < LATE and day > 1
            when = max(0, day - rng.randint(1, 14)) if late else day
            pkgs = [{"package": p, "version": f"1.{rng.choice([50, 50, 51, 99, 100 - 1])}.0"
                     if i == 0 else "1.50.0"} for i, p in enumerate(packages)]
            status, _ = service.handle("POST", f"/deployments/d{d:03}/scans", "Bearer " + SCANNER,
                                       f"k{n[0] + 1}", json.dumps({"day": when, "packages": pkgs}).encode())
            n[0] += 1
            assert status in (200, 409), status
        a = f"A{rng.randrange(180):03}"
        if state.advs[a].withdrawn_day is None:
            post(f"/advisories/{a}/amendments", {"day": day, "severity": rng.choice([10, 50, 80])}, FEED)
        a = f"A{rng.randrange(180):03}"
        adv = state.advs[a]
        if adv.withdrawn_day is None and adv.exploited_day is None:
            post(f"/advisories/{a}/exploited", {"day": day, "since": max(adv.published_day, day - 5)}, FEED)
        for _ in range(2):
            key = rng.choice(list(state.exp))
            post("/acceptances", {"deployment_id": key[0], "advisory_id": key[1],
                                  "until": day + 20, "day": day}, OPS)
    return service, rng


def main():
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 180
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    started = time.monotonic()
    service, rng = build(days, seed)
    state = service.state
    print(f"built in {time.monotonic() - started:.1f}s (peak working set {peak_mb():.0f} MB): "
          f"{len(state.exp)} open exposures, "
          f"{len(state.late_scans)} late scans, {len(state.flags_back)} backdated flags, hw {state.hw}")
    hw = state.hw
    pairs = set()
    while len(pairs) < 50:
        as_of = rng.randint(20, hw - 17)
        pairs.add((as_of, as_of + rng.randint(0, 16)))
    pairs = sorted(pairs)
    reads = []
    for i, (as_of, known) in enumerate(pairs):
        q = f"as_of={as_of}&known={known}"
        reads.append(("summary", f"/summary?{q}", OPS))
        reads.append(("exposures ops", f"/exposures?limit=500&{q}", OPS))
        reads.append(("exposures team", f"/exposures?limit=500&{q}", f"tok-t{i % 20}"))
    profile = cProfile.Profile() if "profile" in sys.argv else None
    took: dict = {}
    total = time.monotonic()
    if profile:
        profile.enable()
    for kind, path, token in reads:
        t0 = time.monotonic()
        status, _ = service.handle("GET", path, "Bearer " + token, None, b"")
        took.setdefault(kind, []).append(time.monotonic() - t0)
        assert status == 200, (path, status)
    if profile:
        profile.disable()
    total = time.monotonic() - total
    for kind, times in took.items():
        print(f"  {kind:16} n={len(times)} mean={sum(times) / len(times) * 1000:.1f} ms "
              f"max={max(times) * 1000:.1f} ms")
    print(f"burst of {len(reads)} distinct cold reads, one at a time: {total:.2f}s "
          f"(the last one waits that long)")
    print(f"lanes cached {len(state.lanes)}, views {len(state.views)}, sums {len(state.known_sums)}")
    if profile:
        pstats.Stats(profile).sort_stats("cumulative").print_stats(18)
    started = time.monotonic()
    for kind, path, token in reads:
        service.handle("GET", path, "Bearer " + token, None, b"")
    print(f"the same burst warm: {time.monotonic() - started:.2f}s")
    if "http" in sys.argv:
        over_http(service, rng, hw)
    if "transfer" in sys.argv:
        started = time.monotonic()
        document = service._export()
        print(f"export {len(document) / 1e6:.0f} MB in {time.monotonic() - started:.2f}s")
        started = time.monotonic()
        status, _ = service.handle("POST", "/_test/import", None, None, document.encode())
        print(f"import status {status} in {time.monotonic() - started:.2f}s; "
              f"peak working set {peak_mb():.0f} MB")


def peak_mb():
    """The process's peak working set (Windows), else 0."""
    try:
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("a", ctypes.c_size_t), ("b", ctypes.c_size_t), ("c", ctypes.c_size_t),
                        ("d", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        kernel, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters),
                                               wintypes.DWORD]
        psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
        return counters.PeakWorkingSetSize / 2 ** 20
    except Exception:  # pylint: disable=broad-except
        return 0.0


def over_http(service, rng, hw):
    """The same on a fresh cache over real HTTP, every request in its own thread."""
    import http.client
    import threading
    from server import Server, make_handler
    server = Server(("127.0.0.1", 0), make_handler(service))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state = service.state

    def get(path, token):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        t0 = time.monotonic()
        conn.request("GET", path, headers={"Authorization": "Bearer " + token})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 200, (path, resp.status)
        return time.monotonic() - t0

    def put_scan(i, day):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        t0 = time.monotonic()
        body = json.dumps({"day": day, "packages": [
            {"package": f"lib{p:03}", "version": "1.50.0" if p else "1.51.0"} for p in range(30)]})
        conn.request("POST", f"/deployments/d{i:03}/scans", body,
                     {"Authorization": "Bearer " + SCANNER, "Idempotency-Key": f"http{i}-{time.time_ns()}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status in (200, 201), resp.status
        return time.monotonic() - t0

    def burst(label, makers):
        times = []
        threads = [threading.Thread(target=lambda m=m: times.append(m())) for m in makers]
        started = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        print(f"  {label:44} n={len(times)} slowest={max(times):.3f}s "
              f"over1s={sum(t > 1 for t in times)} wall={time.monotonic() - started:.2f}s", flush=True)

    def distinct(count, offset):
        seen = set()
        while len(seen) < count:
            as_of = rng.randint(20, hw - 17)
            seen.add((as_of, as_of + rng.randint(0, 16)))
        return sorted(seen)
    for label, kind in (("50x summary", "summary"), ("50x exposures (ops)", "ops"),
                        ("50x exposures (team)", "team")):
        makers = []
        for i, (as_of, known) in enumerate(distinct(50, 0)):
            q = f"as_of={as_of}&known={known}"
            if kind == "summary":
                makers.append(lambda q=q: get(f"/summary?{q}", OPS))
            elif kind == "ops":
                makers.append(lambda q=q: get(f"/exposures?limit=500&{q}", OPS))
            else:
                makers.append(lambda q=q, i=i: get(f"/exposures?limit=500&{q}", f"tok-t{i % 20}"))
        burst(label + ", distinct cold pairs", makers)
    makers = []
    for i, (as_of, known) in enumerate(distinct(50, 1)):
        q = f"as_of={as_of}&known={known}"
        makers += [lambda q=q: get(f"/summary?{q}", OPS), lambda q=q: get(f"/exposures?limit=500&{q}", OPS),
                   lambda q=q, i=i: get(f"/exposures?limit=500&{q}", f"tok-t{i % 20}")]
    burst("150 mixed, distinct cold pairs", makers)
    makers = []
    for i, (as_of, known) in enumerate(distinct(25, 2)):
        q = f"as_of={as_of}&known={known}"
        makers += [lambda q=q: get(f"/summary?{q}", OPS), lambda i=i: put_scan(i * 7 % 300, state.hw - 1 - i % 10)]
    burst("25 late scans + 25 known summaries", makers)
    makers = []
    for i, (as_of, known) in enumerate(distinct(25, 3)):
        q = f"as_of={as_of}&known={known}"
        makers += [lambda q=q, i=i: get(f"/exposures?limit=500&{q}", f"tok-t{i % 20}"),
                   lambda i=i: put_scan(i * 11 % 300, state.hw - 1 - i % 10)]
    burst("25 late scans + 25 known listings", makers)
    server.shutdown()


if __name__ == "__main__":
    main()
