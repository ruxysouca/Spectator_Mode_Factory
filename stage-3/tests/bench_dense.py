"""Dense-shape latency benchmark over real HTTP (not a unit test).

    python tests/bench_dense.py http://127.0.0.1:8080

Resets the service, builds 300 deployments x 30 packages x 100 releases with 600 advisories
(180,000 open exposures), then fires bursts of 50 concurrent requests and prints the slowest
response of each burst. Used to compare revisions: the summary burst is the QA-2 defect.
"""
import http.client
import json
import sys
import threading
import time
import urllib.parse

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
URL = urllib.parse.urlparse(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080")
COUNTER = [0]


def call(method, path, body=None, token=None, key=None, conn=None):
    keep = conn is not None        # a persistent connection spares the client's ephemeral ports
    conn = conn or http.client.HTTPConnection(URL.hostname, URL.port, timeout=30)
    headers = {"Authorization": "Bearer " + token} if token else {}
    if key:
        headers["Idempotency-Key"] = key
    started = time.monotonic()
    conn.request(method, path, None if body is None else json.dumps(body), headers)
    resp = conn.getresponse()
    resp.read()
    if not keep:
        conn.close()
    return resp.status, time.monotonic() - started


def post(token, path, body, conn=None):
    COUNTER[0] += 1
    status, took = call("POST", path, body, token, f"b{COUNTER[0]}-{time.time_ns()}", conn)
    assert status in (200, 201), (path, status)
    return took


def build():
    teams = [f"t{i}" for i in range(20)]
    reset = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": teams[i % 20],
                              "criticality": 1 + i % 5, "windows": [i % 7]} for i in range(300)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    conn = http.client.HTTPConnection(URL.hostname, URL.port, timeout=30)
    conn.request("POST", "/_test/reset", json.dumps(reset))
    reply = conn.getresponse()
    reply.read()
    assert reply.status == 204
    packages = [f"lib{i:03}" for i in range(30)]
    for p in packages:
        for m in range(100):
            post(FEED, "/releases", {"package": p, "version": f"1.{m}.0", "day": 0}, conn)
    for d in range(300):
        post(SCANNER, f"/deployments/d{d:03}/scans",
             {"day": 0, "packages": [{"package": p, "version": "1.50.0"} for p in packages]}, conn)
    for k in range(600):
        post(FEED, "/advisories", {"advisory_id": f"ADV-{k:04}", "package": packages[k % 30],
                                   "ranges": [{"introduced": "1.0.0", "fixed": f"1.{60 + k // 30}.0"}],
                                   "severity": 20 + (k * 7) % 80, "likelihood": 100, "day": 0}, conn)
    return packages


def burst(name, makers):
    times = []

    def one(maker):
        times.append(maker())
    threads = [threading.Thread(target=one, args=(m,)) for m in makers]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"{name:34s} n={len(times)} slowest={max(times):.3f}s over1s={sum(t > 1 for t in times)} "
          f"wall={time.monotonic() - started:.2f}s", flush=True)


def main():
    packages = build()
    print("dense state built", flush=True)
    summary = [lambda: call("GET", "/summary", None, OPS)[1] for _ in range(50)]
    burst("50x GET /summary", summary)
    burst("50x GET /summary (again)", summary)
    day = [1]

    def scan(i):
        day[0] += 1
        return lambda: post(SCANNER, f"/deployments/d{i:03}/scans", {
            "day": day[0], "packages": [{"package": p, "version": f"1.{i % 100}.0"} for p in packages]})
    mixed = []
    for i in range(50):
        mixed.append(lambda: call("GET", "/summary", None, OPS)[1])
        mixed.append(scan(i))
    burst("50x summary + 50x scan interleaved", mixed)
    reads = []
    for i in range(50):
        reads += [lambda: call("GET", "/exposures?limit=500", None, OPS)[1],
                  lambda i=i: call("GET", "/exposures?limit=500", None, f"tok-t{i % 20}")[1],
                  lambda i=i: call("GET", f"/exposures?deployment_id=d{i:03}", None, OPS)[1]]
    burst("150 GET /exposures (ops/team/dep)", reads)
    writes = []
    for i in range(50):
        writes.append(lambda i=i: call("POST", f"/advisories/ADV-{i:04}/exploited", {"day": day[0] + 1},
                                       FEED, f"x{time.time_ns()}")[1])
        writes.append(lambda i=i: call("GET", f"/deployments/d{i:03}", None, OPS)[1])
    burst("50 exploited + 50 GET deployment", writes)
    burst("50x GET /summary after exploits", summary)
    past = []
    for i in range(50):
        when = (i * 2) % (day[0] + 1)
        past += [lambda w=when: call("GET", f"/summary?as_of={w}", None, OPS)[1],
                 lambda w=when: call("GET", f"/exposures?as_of={w}&limit=500", None, OPS)[1],
                 lambda w=when, i=i: call("GET", f"/exposures?as_of={w}&deployment_id=d{i:03}", None, OPS)[1],
                 lambda w=when, i=i: call("GET", f"/deployments/d{i:03}?as_of={w}", None, OPS)[1],
                 lambda w=when, i=i: call("GET", f"/exposures?as_of={w}&limit=500", None, f"tok-t{i % 20}")[1]]
    burst("250 GET as_of reads (50 days)", past)
    eco = []
    for i in range(50):
        when = 1 + i % 6
        eco += [lambda w=when: call("GET", f"/exposures?as_of={w}&ecosystem=wren", None, OPS)[1],
                lambda w=when: call("GET", f"/exposures?as_of={w}&ecosystem=plain&limit=500", None, OPS)[1],
                lambda: call("GET", "/exposures?ecosystem=wren", None, OPS)[1]]
    burst("150 GET exposures by ecosystem", eco)
    plans = [lambda d=d: call("POST", "/plans", {"day": d, "slots": 1000}, OPS, f"p{d}-{time.time_ns()}")[1]
             for d in range(200, 250)]
    burst("50x POST /plans (distinct days)", plans)
    burst("50x POST /plans (same day)", [
        lambda: call("POST", "/plans", {"day": 400, "slots": 1000}, OPS, f"q{time.time_ns()}")[1]
        for _ in range(50)])
    conn = http.client.HTTPConnection(URL.hostname, URL.port, timeout=30)
    started = time.monotonic()
    conn.request("GET", "/_test/export")
    resp = conn.getresponse()
    document = resp.read()
    print(f"GET /_test/export {len(document) // 1024} KB in {time.monotonic() - started:.2f}s", flush=True)
    started = time.monotonic()
    conn.request("POST", "/_test/import", document)
    resp = conn.getresponse()
    resp.read()
    print(f"POST /_test/import status {resp.status} in {time.monotonic() - started:.2f}s", flush=True)
    burst("50x GET /summary after import", summary)


if __name__ == "__main__":
    main()
