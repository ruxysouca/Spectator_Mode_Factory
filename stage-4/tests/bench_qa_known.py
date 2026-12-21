"""QA's known-read shape over real HTTP (not a unit test).

    python tests/bench_qa_known.py http://127.0.0.1:8080

300 deployments in 20 teams; 90 packages in 30 chains of three, 30 versions each, every release
of a package requiring the next one of its chain at the same minor (lockstep); 600 advisories;
every deployment scans ten chains on day 0; days 1 to 179 bring 30 scans a day plus 10 late ones
(1 to 14 days behind) and an amendment every second day. Then 50 simultaneous
`GET /summary?as_of=60+2i&known=60+2i+(i%17)` (cold, every pair distinct), the same as
listings, and 25 late scans in flight with 25 known reads.
"""
import http.client
import json
import random
import sys
import threading
import time
import urllib.parse

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
URL = urllib.parse.urlparse(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080")
COUNT = [0]


def call(method, path, body=None, token=None, conn=None):
    own = conn is None
    conn = conn or http.client.HTTPConnection(URL.hostname, URL.port, timeout=120)
    COUNT[0] += 1
    headers = {"Authorization": "Bearer " + token} if token else {}
    if method == "POST":
        headers["Idempotency-Key"] = f"qa{COUNT[0]}-{time.time_ns()}"
    started = time.monotonic()
    conn.request(method, path, None if body is None else json.dumps(body), headers)
    resp = conn.getresponse()
    data = resp.read()
    if own:
        conn.close()
    return resp.status, time.monotonic() - started, data


def post(path, body, token, conn, ok=(200, 201)):
    status, _, data = call("POST", path, body, token, conn)
    assert status in ok, (path, status, data[:200])
    return status


def chain_packages(chain):
    return [f"c{chain:02}p{i}" for i in range(3)]


def scan_body(rng, day, chains, minors):
    packages = []
    for chain, minor in zip(chains, minors):
        for name in chain_packages(chain):
            packages.append({"package": name, "version": f"1.{minor}.0"})
    return {"day": day, "packages": packages}


def build():
    rng = random.Random(4)
    conn = http.client.HTTPConnection(URL.hostname, URL.port, timeout=120)
    teams = [f"t{i}" for i in range(20)]
    conn.request("POST", "/_test/reset", json.dumps({
        "teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
        "deployments": [{"deployment_id": f"d{i:03}", "team_id": teams[i % 20], "criticality": 1 + i % 5,
                         "windows": [i % 7]} for i in range(300)],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}))
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 204
    for chain in range(30):
        names = chain_packages(chain)
        for index, name in enumerate(names):
            for minor in range(30):
                body = {"package": name, "version": f"1.{minor}.0", "day": 0}
                if index < 2:
                    body["requires"] = [{"package": names[index + 1],
                                         "range": {"introduced": f"1.{minor}.0", "fixed": f"1.{minor + 1}.0"}}]
                post("/releases", body, FEED, conn)
    for a in range(600):
        name = rng.choice([n for c in range(30) for n in chain_packages(c)])
        post("/advisories", {"advisory_id": f"ADV-{a:04}", "package": name,
                             "ranges": [{"introduced": "1.0.0", "fixed": f"1.{rng.randint(8, 27)}.0"}],
                             "severity": rng.choice([20, 45, 75, 95]), "likelihood": 100, "day": 0}, FEED, conn)
    chosen = {}
    for d in range(300):
        chosen[d] = rng.sample(range(30), 10)
        post(f"/deployments/d{d:03}/scans", scan_body(rng, 0, chosen[d], [rng.randint(5, 25) for _ in chosen[d]]),
             SCANNER, conn)
    amended = 0
    for day in range(1, 180):
        for k in range(40):
            late = k >= 30
            d = rng.randrange(300)
            minors = [rng.randint(5, 25) for _ in chosen[d]]
            when = max(0, day - rng.randint(1, 14)) if late else day
            post(f"/deployments/d{d:03}/scans", scan_body(rng, when, chosen[d], minors), SCANNER, conn,
                 ok=(200, 201, 409))
        if day % 2 == 0:
            amended += 1
            post(f"/advisories/ADV-{rng.randrange(600):04}/amendments",
                 {"day": day, "severity": rng.choice([10, 50, 80])}, FEED, conn, ok=(200, 201, 409))
    conn.close()
    return chosen


def burst(name, makers):
    times = []
    threads = [threading.Thread(target=lambda m=m: times.append(m())) for m in makers]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"{name:46s} n={len(times)} slowest={max(times):.3f}s over1s={sum(t > 1 for t in times)} "
          f"wall={time.monotonic() - started:.2f}s", flush=True)


def main():
    started = time.monotonic()
    chosen = build()
    print(f"built in {time.monotonic() - started:.0f}s", flush=True)

    def read(path, token=OPS):
        status, took, _ = call("GET", path, None, token)
        assert status == 200, (path, status)
        return took
    burst("50x summary, as_of=60+2i known=+(i%17)", [
        lambda i=i: read(f"/summary?as_of={60 + 2 * i}&known={60 + 2 * i + i % 17}") for i in range(50)])
    burst("50x exposures ops, same pairs (shifted 1)", [
        lambda i=i: read(f"/exposures?limit=500&as_of={61 + 2 * i}&known={61 + 2 * i + i % 17}") for i in range(50)])
    burst("50x exposures team, same pairs (shifted 2)", [
        lambda i=i: read(f"/exposures?limit=500&as_of={62 + 2 * i}&known={62 + 2 * i + i % 17}", f"tok-t{i % 20}")
        for i in range(50)])

    def late_scan(i):
        def run():
            d = i * 7 % 300
            body = scan_body(None, 178 - i % 10, chosen[d], [10 + i % 9 for _ in chosen[d]])
            status, took, _ = call("POST", f"/deployments/d{d:03}/scans", body, SCANNER)
            assert status in (200, 201, 409), status
            return took
        return run
    makers = []
    for i in range(25):
        makers += [late_scan(i), lambda i=i: read(f"/summary?as_of={63 + 2 * i}&known={63 + 2 * i + i % 17}")]
    burst("25 late scans + 25 known summaries", makers)
    makers = []
    for i in range(25):
        makers += [late_scan(i + 25), lambda i=i: read(f"/exposures?limit=500&as_of={64 + 2 * i}&known={64 + 2 * i + i % 17}")]
    burst("25 late scans + 25 known listings", makers)
    conn = http.client.HTTPConnection(URL.hostname, URL.port, timeout=120)
    started = time.monotonic()
    conn.request("GET", "/_test/export")
    document = conn.getresponse().read()
    print(f"export {len(document) / 1e6:.0f} MB in {time.monotonic() - started:.2f}s")
    started = time.monotonic()
    conn.request("POST", "/_test/import", document)
    resp = conn.getresponse()
    resp.read()
    print(f"import status {resp.status} in {time.monotonic() - started:.2f}s", flush=True)


if __name__ == "__main__":
    main()
