"""Measure the planner: quarter loss against the stage-2 starting policy, and latency.

    python bench_planner.py latency
    python bench_planner.py quarters --harness <dir with world_2.py and held.py> [--large]

`quarters` plays the official stage-2 simulator, unmodified, in process: the simulator keeps
the truth, checks every plan against spec §1 rules 3 and 4 (slots, freezes, yanks) and adds up
the loss, while a stand-in below answers its requests from memory. It needs `httpx`, which the
simulator imports; the service itself does not. `latency` needs the standard library only.
"""
from __future__ import annotations

import argparse
import importlib
import random
import sys
import time
from bisect import insort
from concurrent.futures import ProcessPoolExecutor

from planner import PLAIN, Advisory, Deployment, Upgrade, plan

ECOSYSTEMS = (PLAIN, "wren", "heron", "crane")


def _inside(version, ranges) -> bool:
    return any((low is None or version >= low) and (high is None or version < high)
               for low, high in ranges)


def _fix_days(severity: int) -> int:
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def starting_policy(day, slots, deployments, releases, advisories, fix_by):
    """Spec §14 as stage 2 changes it, behind the planner's signature."""
    ranked = []
    for (deployment_id, advisory_id), due in fix_by.items():
        deployment, advisory = deployments[deployment_id], advisories[advisory_id]
        if day % 7 not in deployment.windows:
            continue
        weight = (deployment.criticality * advisory.severity
                  * (10 if advisory.exploited_day is not None else 1)
                  * (5 if day > due else 1))
        ranked.append((-weight, deployment_id, advisory_id))
    ranked.sort()
    chosen, paid, used = {}, set(), 0
    for _, deployment_id, advisory_id in ranked:
        advisory = advisories[advisory_id]
        package = advisory.package
        if (deployment_id, package) in chosen:
            continue
        running = deployments[deployment_id].packages[package]
        for target in releases.get(package, ()):        # oldest first
            if target <= running or _inside(target, advisory.ranges):
                continue
            if package[0] == PLAIN or (package, target) not in paid:
                if used == slots:
                    continue                            # a later paid release may fit
                used += 1
                paid.add((package, target))
            chosen[deployment_id, package] = Upgrade(deployment_id, package, target)
            break
    return list(chosen.values())


class StandIn:
    """Just enough of the service, in memory, for the simulator to play a quarter."""

    def __init__(self, policy, order):
        self.policy, self.order = policy, order
        self.slowest_plan = 0.0

    def reset(self, body):
        self.deployments = {d["deployment_id"]: {"criticality": d["criticality"],
                                                 "windows": tuple(d["windows"]),
                                                 "packages": {}, "written": {}}
                            for d in body["deployments"]}
        self.releases, self.text, self.advisories = {}, {}, {}
        self.yanked, self.frozen = set(), {}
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
        package = (body.get("ecosystem", PLAIN), body.get("package"))
        if path == "/releases":
            version = self.order(package[0], body["version"])
            insort(self.releases.setdefault(package, []), version)
            self.text[package, version] = body["version"]
            return 201, {}
        if path == "/yanks":
            self.yanked.add((package, self.order(package[0], body["version"])))
            return 200, {}
        if path == "/freezes":
            self.frozen.setdefault(body["deployment_id"], []).append(
                (body["from"], body["until"]))
            return 201, {}
        if path == "/advisories":
            ranges = tuple(tuple(None if r[end] is None else self.order(package[0], r[end])
                                 for end in ("introduced", "fixed")) for r in body["ranges"])
            self.advisories[body["advisory_id"]] = Advisory(
                package, ranges, body["severity"], body["likelihood"], None)
            for deployment_id, row in self.deployments.items():
                if package in row["packages"]:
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
            row = self.deployments[parts[1]]
            row["packages"], row["written"] = {}, {}
            for entry in body["packages"]:
                key = (entry.get("ecosystem", PLAIN), entry["package"])
                row["packages"][key] = self.order(key[0], entry["version"])
                row["written"][key] = entry["version"]
            self._refresh(parts[1], day)
        elif path == "/plans":
            return 201, {"plan": self._plan(day, body["slots"])}
        return 200, {}

    def _plan(self, day, slots):
        working = {d for d in self.deployments
                   if not any(start <= day <= end for start, end in self.frozen.get(d, ()))}
        inputs = (
            day, slots,
            {d: Deployment(row["criticality"], row["windows"], row["packages"])
             for d, row in self.deployments.items() if d in working},
            {p: tuple(v for v in versions if (p, v) not in self.yanked)
             for p, versions in self.releases.items()},
            self.advisories,
            {key: self._due(key) for key in self.opened if key[0] in working})
        started = time.perf_counter()
        upgrades = self.policy(*inputs)
        self.slowest_plan = max(self.slowest_plan, time.perf_counter() - started)
        return {"day": day, "slots": slots, "upgrades": [
            {"deployment_id": u.deployment_id, "ecosystem": u.package[0],
             "package": u.package[1], "version": self.text[u.package, u.version]}
            for u in upgrades]}

    def get(self, _path, _token, **_params):
        """GET /exposures, the one read the simulator makes while playing."""
        rows = []
        for key in sorted(self.opened):
            advisory = self.advisories[key[1]]
            ecosystem, package = advisory.package
            rows.append({"deployment_id": key[0], "advisory_id": key[1],
                         "ecosystem": ecosystem, "package": package,
                         "version": self.deployments[key[0]]["written"][advisory.package],
                         "opened_day": self.opened[key], "fix_by": self._due(key),
                         "exploited": advisory.exploited_day is not None,
                         "overdue": self.accepted > self._due(key)})
        return {"exposures": rows, "has_more": False}


def _play(job):
    harness, seed, sizes, policy = job
    sys.path.insert(0, harness)
    sim = importlib.import_module("world_2")
    stand_in = StandIn(policy, sim.order)
    world = sim.World(sim.make_quarter(seed, **sizes), stand_in)
    return world.play().loss, stand_in.slowest_plan


def quarters(args):
    sys.path.insert(0, args.harness)
    score = importlib.import_module("held").quarter_score
    sizes = (importlib.import_module("world_2").largest() if args.large else {})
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


def _fleet(rng, packages, per_deployment, releases_each, advisories, ranges_each,
           ecosystems=ECOSYSTEMS):
    """A fleet at the spec §2 data volume, every advisory covering most releases."""
    names = [(ecosystems[i % len(ecosystems)], f"p{i:03}") for i in range(packages)]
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
        "the same, 10 ranges an advisory": (30, 30, 100, 600, 10),
        "30 shared packages, no plain ones": (30, 30, 100, 600, 1, ECOSYSTEMS[1:]),
        "one package holds 3000 releases, 600 advisories": (1, 1, 3000, 600, 10, ("wren",)),
        "100 packages, 30 releases and 6 advisories each": (100, 30, 30, 600, 1),
    }
    for label, shape in shapes.items():
        deployments, releases, table, fix_by = _fleet(random.Random(1), *shape)
        for slots in (36, 1000):
            taken = []
            for _ in range(3):
                started = time.perf_counter()
                upgrades = plan(20, slots, deployments, releases, table, fix_by)
                taken.append(time.perf_counter() - started)
            print(f"{label}: {len(fix_by)} open exposures, {slots} slots, "
                  f"{len(upgrades)} upgrades, worst of 3 {max(taken) * 1000:.0f} ms")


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
