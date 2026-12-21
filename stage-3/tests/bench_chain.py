"""Plan latency on a lockstep chain over real HTTP (not a unit test).

    python tests/bench_chain.py http://127.0.0.1:8080 [ecosystem]

300 deployments, each running a 30-package chain c00..c29 of one ecosystem (default wren) where
release 2.0.0 of c_i requires c_{i+1} in [2.0.0, 3.0.0) and 3.0.0 requires [3.0.0, none); the
last package has no release but 1.0.0, so no exposure in the chain can be closed. Deployment j
runs c_i at 2.0.0 for the first j % 30 packages and 1.0.0 beyond (conflicting version windows),
every window is open every day. Advisories cover c00, c10 and c20 (fixed in 2.0.0) and a free
package. Pass `free` as third argument to add a package whose exposure can be closed. Prints the slowest
plan request, cold (distinct days, one at a time) and 20 at once (the late ones answer 409).
"""
import http.client
import json
import sys
import threading
import time
import urllib.parse

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
URL = urllib.parse.urlparse(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080")
ECO = sys.argv[2] if len(sys.argv) > 2 else "wren"
FREE = len(sys.argv) > 3 and sys.argv[3] == "free"     # add a package whose exposure can be closed
COUNTER = [0]


def call(method, path, body=None, token=None, conn=None):
    conn = conn or http.client.HTTPConnection(URL.hostname, URL.port, timeout=60)
    headers = {"Authorization": "Bearer " + token} if token else {}
    COUNTER[0] += 1
    headers["Idempotency-Key"] = f"c{COUNTER[0]}-{time.time_ns()}"
    started = time.monotonic()
    conn.request(method, path, None if body is None else json.dumps(body), headers)
    resp = conn.getresponse()
    data = resp.read()
    return resp.status, time.monotonic() - started, data


def post(token, path, body, conn):
    status, took, data = call("POST", path, body, token, conn)
    assert status in (200, 201, 204) or (path == "/plans" and status == 409), (path, status, data[:200])
    return took, data


def build():
    reset = {"teams": [{"team_id": "t0", "token": "tok-t0"}],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": "t0", "criticality": 1 + i % 5,
                              "windows": list(range(7))} for i in range(300)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    conn = http.client.HTTPConnection(URL.hostname, URL.port, timeout=60)
    conn.request("POST", "/_test/reset", json.dumps(reset))
    r = conn.getresponse()
    r.read()
    assert r.status == 204
    names = [f"c{i:02}" for i in range(30)]
    for i, name in enumerate(names):
        for version in ("1.0.0", "2.0.0", "3.0.0"):
            if i == 29 and version != "1.0.0":
                continue
            body = {"ecosystem": ECO, "package": name, "version": version, "day": 0}
            if i < 29 and version == "2.0.0":
                body["requires"] = [{"package": names[i + 1], "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}]
            if i < 29 and version == "3.0.0":
                body["requires"] = [{"package": names[i + 1], "range": {"introduced": "3.0.0", "fixed": None}}]
            post(FEED, "/releases", body, conn)
    if FREE:
        for version in ("1.0.0", "2.0.0"):
            post(FEED, "/releases", {"ecosystem": ECO, "package": "free", "version": version, "day": 0}, conn)
    for name in ("c00", "c10", "c20") + (("free",) if FREE else ()):
        post(FEED, "/advisories", {"advisory_id": "A-" + name, "ecosystem": ECO, "package": name,
                                   "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                                   "severity": 80, "likelihood": 100, "day": 0}, conn)
    for j in range(300):
        packages = [{"ecosystem": ECO, "package": n, "version": "2.0.0" if i < j % 30 else "1.0.0"}
                    for i, n in enumerate(names)]
        packages[29]["version"] = "1.0.0"
        if FREE:
            packages.append({"ecosystem": ECO, "package": "free", "version": "1.0.0"})
        post(SCANNER, f"/deployments/d{j:03}/scans", {"day": 0, "packages": packages}, conn)
    return conn


def main():
    conn = build()
    cold = []
    for day in range(0, 12):
        took, data = post(OPS, "/plans", {"day": day, "slots": 3 + day % 4}, conn)
        cold.append((took, len(json.loads(data)["plan"]["upgrades"])))
    print("one at a time (distinct days):", " ".join(f"{t:.3f}s/{n}up" for t, n in cold))
    print(f"slowest cold plan: {max(t for t, _ in cold):.3f}s")
    results = []

    def one(day):
        c = http.client.HTTPConnection(URL.hostname, URL.port, timeout=120)
        took, _ = post(OPS, "/plans", {"day": day, "slots": 5}, c)
        results.append(took)

    threads = [threading.Thread(target=one, args=(100 + i,)) for i in range(20)]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"20 plans at once on distinct days: wall {time.monotonic() - started:.2f}s, "
          f"slowest {max(results):.2f}s (they queue behind each other: each is a request of its own)")


if __name__ == "__main__":
    main()
