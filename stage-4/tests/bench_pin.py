"""Plan latency on pinned-minor requirements, in process (not a unit test):

    python tests/bench_pin.py SHAPE [slots] [seed] [--prof]     (env NOPLANNER=1: the baseline alone)

300 deployments, 95 wren packages x 30 releases (2850), 600 advisories, 30 packages per
deployment (~58k open exposures), every window open every day. SHAPE pin3: release 1.v.0 of p_i requires p_{i+1..i+3} in [1.v.0, 1.v+1.0); chain: requires p_{i+1} only,
last package has no newer release."""
import contextlib
import cProfile
import io
import json
import os
import pstats
import random
import shutil
import sys
import tempfile
import time

stage = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
shape = sys.argv[1] if len(sys.argv) > 1 else "pin3"
slots = int(sys.argv[2]) if len(sys.argv) > 2 else 20
seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
prof = "--prof" in sys.argv
ECO = os.environ.get("ECO", "wren")
sys.path.insert(0, stage)
import service as sm  # noqa: E402
if os.environ.get("NOPLANNER"): sm._planner = None
FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
rng = random.Random(seed)
d = tempfile.mkdtemp(); svc = sm.Service(d); n = [0]
def call(tok, path, body, ok=(200, 201, 204)):
    n[0] += 1
    st, raw = svc.handle("POST", path, "Bearer " + tok, f"k{n[0]}", json.dumps(body).encode())
    assert st in ok, (st, raw[:200]); return st, raw
N, V, D = 95, 30, 300
reset = {"teams": [{"team_id": "t0", "token": "tok"}], "deployments": [
    {"deployment_id": f"d{i:03}", "team_id": "t0", "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(D)],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
svc.handle("POST", "/_test/reset", None, None, json.dumps(reset).encode())
names = [f"p{i:03}" for i in range(N)]
fan = 3 if shape == "pin3" else 1
for i, nm in enumerate(names):
    top = V - 1 if (shape == "chain" and i == N - 1) else V
    for v in range(top):
        reqs = [{"package": names[i + k], "range": {"introduced": f"1.{v}.0", "fixed": f"1.{v+1}.0"}}
                for k in range(1, fan + 1) if i + k < N]
        call(FEED, "/releases", {"ecosystem": ECO, "package": nm, "version": f"1.{v}.0", "day": 0, "requires": reqs})
for a in range(600):
    nm = rng.choice(names); k = rng.randint(V // 2, V - 1)
    call(FEED, "/advisories", {"advisory_id": f"A{a:03}", "ecosystem": ECO, "package": nm,
         "ranges": [{"introduced": None, "fixed": f"1.{k}.0"}], "severity": rng.randint(10, 90), "likelihood": rng.randint(0, 100), "day": 0})
for j in range(D):
    s = rng.randint(0, N - 30); base = rng.randint(0, V // 2)
    pk = [{"ecosystem": ECO, "package": names[i], "version": f"1.{base}.0"} for i in range(s, s + 30)]
    call(SCANNER, f"/deployments/d{j:03}/scans", {"day": 0, "packages": pk})
print("exposures", len(svc.state.exp), "releases", sum(len(v) for v in svc.state.rel_sorted.values()), flush=True)
times = []
for day in range(4):
    err = io.StringIO(); t = time.monotonic()
    pr = cProfile.Profile() if prof and day == 1 else None
    with contextlib.redirect_stderr(err):
        if pr: pr.enable()
        st, raw = call(OPS, "/plans", {"day": day, "slots": slots})
        if pr: pr.disable()
    took = time.monotonic() - t; times.append(took)
    print(f"day {day}: {took:.3f}s upgrades {len(json.loads(raw)['plan']['upgrades'])} fallbacks {err.getvalue().count('plan-fallback')}", flush=True)
    if pr:
        s = io.StringIO(); pstats.Stats(pr, stream=s).sort_stats("cumulative").print_stats(18); print(s.getvalue()[:3500])
print("slowest", max(times))
if "--burst" in sys.argv:           # 50 requests at once on distinct days: they queue on the lock
    import threading
    took, codes = [], []

    def one(day):
        t0 = time.monotonic()
        with contextlib.redirect_stderr(io.StringIO()):
            status, raw = svc.handle("POST", "/plans", "Bearer " + OPS, f"b{day}",
                                     json.dumps({"day": day, "slots": slots}).encode())
        took.append(time.monotonic() - t0)
        codes.append((status, len(json.loads(raw)["plan"]["upgrades"]) if status == 201 else 0))
    threads = [threading.Thread(target=one, args=(10 + i,)) for i in range(50)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"burst of 50 distinct days: wall {time.monotonic() - t0:.2f}s slowest {max(took):.2f}s "
          f"accepted {sum(c[0] == 201 for c in codes)} upgrades/plan "
          f"{[c[1] for c in sorted(codes)][:8]}...")
shutil.rmtree(d, ignore_errors=True)
