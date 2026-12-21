"""Measure the planner: quarter loss against the spec §14 starting policy, and latency.

    python bench_planner.py latency
    python bench_planner.py quarters --harness <dir with world_1.py and held.py> [--large]

`quarters` plays the official stage-1 simulator, unmodified, in process: the simulator keeps
the truth, checks every plan against spec §1 rules 3 and 4 and adds up the loss, while a
stand-in below answers its requests from memory. It needs `httpx`, which the simulator
imports; the service itself does not. `latency` needs the standard library only.
"""
from __future__ import annotations

import argparse
import importlib
import random
import sys
import time
from bisect import insort
from concurrent.futures import ProcessPoolExecutor

from planner import Advisory, Deployment, Upgrade, plan


def _version(text: str) -> tuple[int, int, int]:
    major, minor, patch = text.split(".")
    return int(major), int(minor), int(patch)


def _inside(version, ranges) -> bool:
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def _fix_days(severity: int) -> int:
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def starting_policy(day, slots, deployments, releases, advisories, fix_by):
    """Spec §14, behind the planner's signature."""
    ranked = []
    for (deployment_id, advisory_id), due in fix_by.items():
        deployment, advisory = deployments[deployment_id], advisories[advisory_id]
        if day % 7 not in deployment.windows:
            continue
        running = deployment.packages[advisory.package]
        target = next((v for v in releases.get(advisory.package, ())
                       if v > running and not _inside(v, advisory.ranges)), None)
        if target is None:
            continue
        weight = (deployment.criticality * advisory.severity
                  * (10 if advisory.exploited_day is not None else 1)
                  * (5 if day > due else 1))
        ranked.append((-weight, deployment_id, advisory_id, advisory.package, target))
    ranked.sort()
    chosen = {}
    for _, deployment_id, _, package, target in ranked:
        if len(chosen) >= slots:
            break
        chosen.setdefault((deployment_id, package), Upgrade(deployment_id, package, target))
    return list(chosen.values())


class StandIn:
    """Just enough of the service, in memory, for the simulator to play a quarter."""

    def __init__(self, policy):
        self.policy = policy
        self.slowest_plan = 0.0

    def reset(self, body):
        self.deployments = {d["deployment_id"]: {"criticality": d["criticality"],
                                                 "windows": tuple(d["windows"]),
                                                 "packages": {}}
                            for d in body["deployments"]}
        self.releases, self.advisories, self.published = {}, {}, {}
        self.opened = {}            # (deployment_id, advisory_id) -> opened day
        self.accepted = 0

    def _refresh(self, deployment_id, day):
        packages = self.deployments[deployment_id]["packages"]
        holds = {a for a, adv in self.advisories.items()
                 if adv.package in packages and _inside(packages[adv.package], adv.ranges)}
        for key in [k for k in self.opened if k[0] == deployment_id and k[1] not in holds]:
            del self.opened[key]
        for advisory_id in holds:
            self.opened.setdefault((deployment_id, advisory_id), day)

    def _due(self, key):
        return self.opened[key] + _fix_days(self.advisories[key[1]].severity)

    def post(self, path, _token, body, _key):
        day, parts = body["day"], path.strip("/").split("/")
        self.accepted = max(self.accepted, day)
        if path == "/releases":
            insort(self.releases.setdefault(body["package"], []), _version(body["version"]))
            return 201, {}
        if path == "/advisories":
            ranges = tuple(tuple(None if r[end] is None else _version(r[end])
                                 for end in ("introduced", "fixed")) for r in body["ranges"])
            self.advisories[body["advisory_id"]] = Advisory(
                body["package"], ranges, body["severity"], body["likelihood"], None)
            for deployment_id, row in self.deployments.items():
                if body["package"] in row["packages"]:
                    self._refresh(deployment_id, day)
            return 201, {}
        if parts[-1] == "exploited":
            old = self.advisories[parts[1]]
            self.advisories[parts[1]] = Advisory(old.package, old.ranges, old.severity,
                                                 old.likelihood, day)
        elif parts[-1] == "changes":
            row = self.deployments[parts[1]]
            row["criticality"] = body.get("criticality", row["criticality"])
            row["windows"] = tuple(body.get("windows", row["windows"]))
        elif parts[-1] == "scans":
            self.deployments[parts[1]]["packages"] = {
                p["package"]: _version(p["version"]) for p in body["packages"]}
            self._refresh(parts[1], day)
        elif path == "/plans":
            inputs = (day, body["slots"],
                      {d: Deployment(**row) for d, row in self.deployments.items()},
                      {p: tuple(vs) for p, vs in self.releases.items()},
                      self.advisories,
                      {key: self._due(key) for key in self.opened})
            started = time.perf_counter()
            upgrades = self.policy(*inputs)
            self.slowest_plan = max(self.slowest_plan, time.perf_counter() - started)
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": [
                {"deployment_id": u.deployment_id, "package": u.package,
                 "version": ".".join(map(str, u.version))} for u in upgrades]}}
        return 200, {}

    def get(self, _path, _token, **_params):
        """GET /exposures, the one read the simulator makes while playing."""
        rows = []
        for key in sorted(self.opened):
            advisory = self.advisories[key[1]]
            running = self.deployments[key[0]]["packages"][advisory.package]
            rows.append({"deployment_id": key[0], "advisory_id": key[1],
                         "package": advisory.package,
                         "version": ".".join(map(str, running)),
                         "opened_day": self.opened[key], "fix_by": self._due(key),
                         "exploited": advisory.exploited_day is not None,
                         "overdue": self.accepted > self._due(key)})
        return {"exposures": rows, "has_more": False}


def _play(job):
    harness, seed, sizes, policy = job
    sys.path.insert(0, harness)
    sim = importlib.import_module("world_1")
    stand_in = StandIn(policy)
    world = sim.World(sim.make_quarter(seed, **sizes), stand_in)
    return world.play().loss, stand_in.slowest_plan


def quarters(args):
    sys.path.insert(0, args.harness)
    score = importlib.import_module("held").quarter_score
    sizes = (importlib.import_module("world_1").largest() if args.large else {})
    first, _, last = args.seeds.partition("-")
    seeds = range(int(first), int(last or first) + 1)
    with ProcessPoolExecutor(args.jobs) as pool:
        start = list(pool.map(_play, [(args.harness, s, sizes, starting_policy) for s in seeds]))
        ours = list(pool.map(_play, [(args.harness, s, sizes, plan) for s in seeds]))
    print(f"{'seed':>5} {'start_loss':>12} {'loss':>12} {'score':>6} {'slowest_ms':>10}")
    scores = []
    for seed, (before, _), (after, slowest) in zip(seeds, start, ours):
        scores.append(score(after, before))
        print(f"{seed:>5} {before:>12} {after:>12} {scores[-1]:>6} {slowest * 1000:>10.0f}")
    print(f"mean score {sum(scores) / len(scores):.1f}, lowest {min(scores):.1f}")


def _fleet(rng, packages, per_deployment, releases_each, advisories, ranges_each):
    """A fleet at the spec §2 data volume, every advisory covering most releases."""
    names = [f"p{i:03}" for i in range(packages)]
    versions = tuple((1, i // 100, i % 100) for i in range(releases_each))
    releases = dict.fromkeys(names, versions)
    deployments = {
        f"d{i:03}": Deployment(rng.randint(1, 5), tuple(range(7)),
                               {n: versions[rng.randrange(releases_each // 2)]
                                for n in names[:per_deployment]})
        for i in range(300)}
    table = {}
    for i in range(advisories):
        edges = sorted(rng.sample(versions[releases_each // 2:], 2 * ranges_each - 1))
        edges = [None, *edges]
        table[f"a{i:03}"] = Advisory(
            names[i % per_deployment],
            tuple((edges[2 * j], edges[2 * j + 1]) for j in range(ranges_each)),
            rng.randint(0, 100), rng.randint(0, 1000), None)
    by_package = {}
    for advisory_id, advisory in table.items():
        by_package.setdefault(advisory.package, []).append((advisory_id, advisory))
    fix_by = {(d, a): rng.randint(0, 40)
              for d, dep in deployments.items() for name, running in dep.packages.items()
              for a, adv in by_package.get(name, ()) if _inside(running, adv.ranges)}
    return deployments, releases, table, fix_by


def latency(_args):
    shapes = {
        "30 packages, 100 releases and 20 advisories each": (30, 30, 100, 600, 1),
        "30 packages, 100 releases, 10 ranges an advisory": (30, 30, 100, 600, 10),
        "one package holds 3000 releases, 600 advisories": (1, 1, 3000, 600, 10),
        "100 packages, 30 releases and 6 advisories each": (100, 30, 30, 600, 1),
    }
    for label, shape in shapes.items():
        deployments, releases, table, fix_by = _fleet(random.Random(1), *shape)
        taken = []
        for _ in range(3):
            started = time.perf_counter()
            upgrades = plan(20, 1000, deployments, releases, table, fix_by)
            taken.append(time.perf_counter() - started)
        print(f"{label}: {len(fix_by)} open exposures, {len(upgrades)} upgrades, "
              f"worst of 3 {max(taken) * 1000:.0f} ms")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("latency").set_defaults(run=latency)
    play = modes.add_parser("quarters")
    play.add_argument("--harness", required=True)
    play.add_argument("--seeds", default="101-112")
    play.add_argument("--large", action="store_true", help="the largest quarter of spec §2")
    play.add_argument("--jobs", type=int, default=4)
    play.set_defaults(run=quarters)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
