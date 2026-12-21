"""Requirements between packages (stage 3): pure functions over plain data.

A package P is `(ecosystem, name)`, a version V a vers.py key, a deployment's running packages
a `Run` `{P: V}`. `Req` maps `(P, V)` (a release) to what it requires, a tuple of
`(P required, V introduced | None, V fixed | None)`; a release missing from it requires
nothing. `Rel` maps P to its ascending, not yanked release keys.

    via(running, requires)          the top-level packages that reach each running package
    valid(running, changes, req)    do `changes`, carried out together, leave every requirement
                                    of and on a changed package holding (rule 3)
    bundle(...)                     the fewest further upgrades of one deployment that let one
                                    more package move (rule 3's set, rule 4's witness)
"""
from __future__ import annotations


class SearchLimit(RuntimeError):
    """`bundle` gave up after its node budget: nothing is known about the question."""


def holds(key, low, high) -> bool:
    """Whether version `key` is inside the requirement's range."""
    return (low is None or key >= low) and (high is None or key < high)


def via(running: dict, requires: dict) -> dict:
    """{package: tuple of the names of the top-level packages that reach it}, in name order.
    A package requires another on a deployment when the release it runs lists it, whether
    or not the requirement holds. A top-level package is one that nothing running requires;
    it reaches itself and, through requirements, what they require. Packages only a cycle
    reaches have no top-level package."""
    edges = {}
    required = set()
    for pk, key in running.items():
        found = [dst for dst, _, _ in requires.get((pk, key), ()) if dst in running and dst != pk]
        edges[pk] = found
        required.update(found)
    reached = {pk: set() for pk in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            pk = stack.pop()
            if pk in seen:
                continue
            seen.add(pk)
            reached[pk].add(top[1])
            stack.extend(edges[pk])
    return {pk: tuple(sorted(names)) for pk, names in reached.items()}


def _violations(after: dict, changed, requires: dict) -> list:
    """Requirements of or on a package of `changed` that do not hold in `after`, as
    `(source, destination, low, high)`."""
    found = []
    for pk, key in after.items():
        for dst, low, high in requires.get((pk, key), ()):
            if pk in changed or dst in changed:
                there = after.get(dst)
                if there is None or not holds(there, low, high):
                    found.append((pk, dst, low, high))
    return found


def valid(running: dict, changes: dict, requires: dict) -> bool:
    """Rule 3's sentence: after `changes` ({P: V}) are carried out together on a deployment
    running `running`, every requirement of a changed package holds, and so does every
    requirement on one. Other requirements, held or broken before, do not matter."""
    return not _violations({**running, **changes}, changes.keys(), requires)


class Context:
    """`valid` for many sets of changes on one deployment: the requirements on each running
    package are indexed once, so a check looks only at the packages it changes."""

    def __init__(self, running: dict, requires: dict):
        self.running, self.requires = running, requires
        self.incoming: dict = {}
        for pk, key in running.items():
            for dst, low, high in requires.get((pk, key), ()):
                self.incoming.setdefault(dst, []).append((pk, low, high))

    def valid(self, changes: dict) -> bool:
        running, requires = self.running, self.requires
        for pk, key in changes.items():
            for dst, low, high in requires.get((pk, key), ()):
                there = changes.get(dst) or running.get(dst)
                if there is None or not holds(there, low, high):
                    return False
            for src, low, high in self.incoming.get(pk, ()):
                if src not in changes and not holds(key, low, high):
                    return False
        return True


def bundle(running: dict, chosen: dict, package, targets, releases: dict, requires: dict,
           paid, remaining: int, limit: int = 20000):
    """The fewest further upgrades `{P: V}`, on top of `chosen` (upgrades already in the plan
    for this deployment, which stay as they are), that move `package` to one of `targets`
    (ascending newer releases) and leave rule 3's requirements holding; None when there is
    none. Further upgrades add at most `remaining` slots: a plain upgrade takes one, a
    non-plain `(P, V)` takes one unless `paid` (the non-plain upgrades already in the plan)
    holds it, and one `(P, V)` is paid once. Among the smallest sets the oldest target and the
    oldest versions of forced packages win. Raises SearchLimit after `limit` search nodes."""
    if package in chosen or package not in running:
        return None
    base = {**running, **chosen}
    fixed = set(chosen)
    budget = [limit]
    failed: dict = {}          # state -> whether the failure was only for lack of depth

    def newer(pk):
        if pk not in running:
            return ()
        floor = running[pk]
        return [v for v in releases.get(pk, ()) if v > floor]

    def cost(new) -> int:
        groups, total = set(), 0
        for pk, v in new.items():
            if pk[0] == "plain":
                total += 1
            elif (pk, v) not in paid and (pk, v) not in groups:
                groups.add((pk, v))
                total += 1
        return total

    def search(new: dict, depth: int):
        """(solution or None, whether a deeper search could find more)."""
        state = (frozenset(new.items()), depth)
        if state in failed:
            return None, failed[state]
        budget[0] -= 1
        if budget[0] < 0:
            raise SearchLimit(f"more than {limit} nodes")
        changed = fixed | new.keys()
        after = {**base, **new}
        broken = _violations(after, changed, requires)
        if not broken:
            return dict(new), False
        deeper = False
        if depth == 0:
            deeper = True
        else:
            options = None
            for src, dst, low, high in broken:
                if src in changed and dst in changed:      # two fixed ends: nothing can mend it
                    options = []
                    break
                if src in changed:                          # dst must move into the range
                    found = [(dst, v) for v in newer(dst) if holds(v, low, high)]
                else:                                       # src must move to a release that
                    there = after[dst]                      # drops or satisfies the edge
                    found = [(src, v) for v in newer(src)
                             if all(d != dst or holds(there, lo, hi)
                                    for d, lo, hi in requires.get((src, v), ()))]
                if options is None or len(found) < len(options):
                    options = found
                if not options:
                    break
            for pk, v in options:
                trial = {**new, pk: v}
                if cost(trial) > remaining:
                    continue
                found, more = search(trial, depth - 1)
                if found is not None:
                    return found, False
                deeper = deeper or more
        failed[state] = deeper
        return None, deeper

    free = len(running) - len(fixed & running.keys())
    for depth in range(0, free):                  # further upgrades beyond the first one
        deeper = False
        for target in targets:
            new = {package: target}
            if cost(new) > remaining:
                continue
            found, more = search(new, depth)
            if found is not None:
                return found
            deeper = deeper or more
        if not deeper:                            # every branch ended, none for want of depth
            return None
    return None
