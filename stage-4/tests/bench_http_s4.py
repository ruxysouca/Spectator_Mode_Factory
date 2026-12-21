"""Stage-4 dense-shape latency benchmark over real HTTP (not a unit test).

    python tests/bench_http_s4.py http://127.0.0.1:8080

Builds the dense state of bench_dense.py (180,000 open exposures), then fires bursts of 50
concurrent stage-4 requests: late scans, amendments, withdrawals, backdated flags, acceptances,
`known` reads at distinct cutoffs (cold, then warm), plans, and the export/import round trip.
"""
import sys
import time

import bench_dense as b

call, post, burst, FEED, SCANNER, OPS = b.call, b.post, b.burst, b.FEED, b.SCANNER, b.OPS


def main():
    packages = b.build()
    print("dense state built", flush=True)
    day = 0
    # a stretch of days so that late scans and known cutoffs have a past to rewrite
    for d in range(1, 31):
        day = d
        for i in range(0, 300, 30):
            post(SCANNER, f"/deployments/d{(i + d) % 300:03}/scans",
                 {"day": d, "packages": [{"package": p, "version": f"1.{(i + d) % 100}.0"} for p in packages]})
    print(f"days 1..30 played", flush=True)
    hw = day

    late = []
    for i in range(50):
        late.append(lambda i=i: post(SCANNER, f"/deployments/d{(i * 6 + 1) % 300:03}/scans",
                                     {"day": hw - 1 - i % 10,
                                      "packages": [{"package": p, "version": f"1.{(i * 3) % 100}.0"}
                                                   for p in packages]}))
    burst("50x late scans", late)
    burst("50x amendments", [
        lambda k=k: post(FEED, f"/advisories/ADV-{k:04}/amendments",
                         {"day": hw + 1, "severity": 30 + k % 60}) for k in range(50)])
    burst("50x acceptances", [
        lambda k=k: call("POST", "/acceptances", {"deployment_id": f"d{k:03}", "advisory_id": f"ADV-{k:04}",
                                                  "until": hw + 40, "day": hw + 1},
                         OPS, f"acc{k}-{time.time_ns()}")[1] for k in range(50)])
    burst("50x backdated flags", [
        lambda k=k: call("POST", f"/advisories/ADV-{100 + k:04}/exploited", {"day": hw + 1, "since": hw - k % 5},
                         FEED, f"flag{k}-{time.time_ns()}")[1] for k in range(50)])
    burst("50x withdrawals", [
        lambda k=k: post(FEED, f"/advisories/ADV-{200 + k:04}/withdrawal", {"day": hw + 1}) for k in range(50)])

    def known_reads(label):
        reads = []
        for i in range(50):
            known = hw - i % 25
            as_of = max(0, known - i % 5)
            reads += [lambda a=as_of, k=known: call("GET", f"/summary?as_of={a}&known={k}", None, OPS)[1],
                      lambda a=as_of, k=known: call("GET", f"/exposures?as_of={a}&known={k}&limit=500", None, OPS)[1],
                      lambda a=as_of, k=known, i=i: call("GET", f"/exposures?as_of={a}&known={k}&deployment_id=d{i:03}",
                                                         None, OPS)[1],
                      lambda a=as_of, k=known, i=i: call("GET", f"/exposures?as_of={a}&known={k}&limit=500", None,
                                                         f"tok-t{i % 20}")[1]]
        burst(label, reads)
    known_reads("200 known reads, cold (25 cutoffs)")
    known_reads("200 known reads, warm")
    burst("50x GET /summary", [lambda: call("GET", "/summary", None, OPS)[1] for _ in range(50)])
    burst("50x POST /plans (distinct days)", [
        lambda d=d: call("POST", "/plans", {"day": hw + 2 + d, "slots": 1000}, OPS, f"p{d}-{time.time_ns()}")[1]
        for d in range(50)])
    burst("50x POST /plans (same day)", [
        lambda: call("POST", "/plans", {"day": hw + 200, "slots": 1000}, OPS, f"q{time.time_ns()}")[1]
        for _ in range(50)])
    import http.client
    conn = http.client.HTTPConnection(b.URL.hostname, b.URL.port, timeout=60)
    started = time.monotonic()
    conn.request("GET", "/_test/export")
    document = conn.getresponse().read()
    print(f"GET /_test/export {len(document) // 1024} KB in {time.monotonic() - started:.2f}s", flush=True)
    started = time.monotonic()
    conn.request("POST", "/_test/import", document)
    resp = conn.getresponse()
    resp.read()
    print(f"POST /_test/import status {resp.status} in {time.monotonic() - started:.2f}s", flush=True)
    burst("200 known reads after import", [
        lambda k=k: call("GET", f"/summary?as_of={hw - 3}&known={hw - k % 20}", None, OPS)[1] for k in range(50)])


if __name__ == "__main__":
    main()
