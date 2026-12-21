"""Requirements between packages (stage 3): pure helpers over plain data, no service state.

A package is (ecosystem, name); a version is a vers.py key. What a release requires is a tuple
of `(package, (introduced key | None, fixed key | None))`; `needs(package, key)` returns it for
the release a deployment runs.
"""
from __future__ import annotations


def holds(key, wanted) -> bool:
    """Whether version `key` of a package is inside the range `wanted` of a requirement."""
    low, high = wanted
    return (low is None or key >= low) and (high is None or key < high)


def top_level(running: dict, needs) -> set:
    """The packages of `running` ({package: key}) that no other running package requires."""
    required = set()
    for pk, key in running.items():
        for dep, _ in needs(pk, key):
            if dep in running and dep != pk:
                required.add(dep)
    return set(running) - required


def via_map(running: dict, needs) -> dict:
    """{package: tuple of the names of the top-level packages that reach it}, in name order.
    A package reaches what it requires, and itself; cycles with no top-level package are not
    reached by anything."""
    edges = {pk: [dep for dep, _ in needs(pk, key) if dep in running and dep != pk]
             for pk, key in running.items()}
    reached = {pk: set() for pk in running}
    for top in sorted(top_level(running, needs)):
        seen, stack = set(), [top]
        while stack:
            pk = stack.pop()
            if pk in seen:
                continue
            seen.add(pk)
            reached[pk].add(top[1])
            stack.extend(edges[pk])
    return {pk: tuple(sorted(names)) for pk, names in reached.items()}


def broken(running: dict, moved, needs):
    """The first requirement on or of a package in `moved` that does not hold in `running`
    (the versions after the upgrades are carried out), as
    `(package, key, required package, range, key it runs or None)`; None when all hold.
    A requirement counts when its holder or what it requires moved (stage 3, rule 3)."""
    for pk in sorted(running):
        key = running[pk]
        for dep, wanted in needs(pk, key):
            if pk not in moved and dep not in moved:
                continue
            there = running.get(dep)
            if there is None or not holds(there, wanted):
                return pk, key, dep, wanted, there
    return None


def allowed(running: dict, upgrades: dict, needs) -> bool:
    """Rule 3's requirement sentence: after `upgrades` ({package: key}) are carried out
    together on a deployment running `running`, every requirement of an upgraded package holds,
    and so does every requirement on an upgraded package."""
    after = {**running, **upgrades}
    return broken(after, upgrades.keys(), needs) is None
