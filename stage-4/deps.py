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

import bisect
import time


ANY = 1 << 60                      # "for every budget", in a remembered answer


class SearchLimit(RuntimeError):
    """`bundle` gave up after its node budget: nothing is known about the question."""


class Shared(dict):
    """`releases` for one planning request: `{P: ascending, not yanked release keys}` that also
    carries what the callers of `bundle` (the planner, the baseline and the service's check)
    share while it lasts: the `requires` it was made for, a memo of `bundle` answers and a
    `deadline` (a `time.monotonic()` value, or None) after which `bundle` raises SearchLimit.
    Keep it for one request only: the memo is valid while releases and requires stay as they
    were when it was made."""

    MEMO_KEYS = 20000                 # past this many questions the memo starts afresh
    PER_KEY = 8                       # answers kept for one question (they differ in `paid`)

    def __init__(self, releases=(), requires=None, deadline=None):
        super().__init__(releases)
        self.requires = requires
        self.deadline = deadline
        self.memo: dict = {}
        self.forced: dict = {}            # inventory -> Forced
        self.repairs: dict = {}           # (kind, package, its running key, ...) -> moves that mend an edge
        self.dead: dict = {}              # inventory and plan -> upgrade -> [(paid answers, budget)]
        self.hits = self.misses = 0

    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() > self.deadline


def holds(key, low, high) -> bool:
    """Whether version `key` is inside the requirement's range."""
    return (low is None or key >= low) and (high is None or key < high)


INF = 1 << 30


class Forced:
    """What moving one package of a deployment drags along, from the running versions alone, so
    that `bundle` can prove "none" without a search. `T(p)` are the releases newer than
    `running[p]` that rule 3 lets exist here (they require installed packages only). Moving `p`
    forces `q` when every `T(p)` release has a requirement on `q` that `running[q]` fails, and
    moving `q` forces `p` when `p`'s running release requires `q` and every `T(q)` release fails
    that range. `bound(p, ...)` is the number of slots that must be spent to move `p`: the
    forced packages not already in the plan, non-plain ones free when one of their `T` releases
    is paid; INF when one of them cannot move at all."""

    def __init__(self, running: dict, requires: dict, releases):
        self.running, self.requires, self.releases = running, requires, releases
        self._t: dict = {}
        self._succ: dict = {}
        self._closure: dict = {}
        self._inc: dict | None = None

    def T(self, pk) -> tuple:
        found = self._t.get(pk)
        if found is None:
            running = self.running
            keys = self.releases.get(pk, ())
            requires = self.requires
            found = self._t[pk] = tuple(
                t for t in keys[bisect.bisect_right(keys, running[pk]):]
                if all(r[0] in running for r in requires.get((pk, t), ())))
        return found

    def succ(self, pk) -> tuple:
        found = self._succ.get(pk)
        if found is not None:
            return found
        running, requires = self.running, self.requires
        out = set()
        moves = self.T(pk)
        if moves:
            first = [(q, lo, hi) for q, lo, hi in requires.get((pk, moves[0]), ())
                     if q in running and not holds(running[q], lo, hi)]
            for q, _, _ in first:
                if all(any(d == q and not holds(running[q], lo, hi)
                           for d, lo, hi in requires.get((pk, t), ())) for t in moves[1:]):
                    out.add(q)
        if self._inc is None:
            self._inc = {}
            for src, key in running.items():
                for dst, lo, hi in requires.get((src, key), ()):
                    if dst in running:
                        self._inc.setdefault(dst, []).append((src, lo, hi))
        for src, lo, hi in self._inc.get(pk, ()):
            if all(not holds(t, lo, hi) for t in moves):
                out.add(src)
        out.discard(pk)
        found = self._succ[pk] = tuple(out)
        return found

    def closure(self, pk) -> tuple:
        """`pk` and everything its move forces, through packages of any kind."""
        found = self._closure.get(pk)
        if found is None:
            seen, stack = {pk}, [pk]
            while stack:
                for q in self.succ(stack.pop()):
                    if q not in seen:
                        seen.add(q)
                        stack.append(q)
            found = self._closure[pk] = tuple(seen)
        return found

    def bound(self, pk, chosen, paid, touched=None) -> int:
        """Slots needed at least to move `pk` (not chosen); `touched` collects the `paid`
        questions the answer depends on. Packages already in the plan are not counted and
        pass nothing on (they move to a version the plan chose, whatever the running one
        forces)."""
        if not chosen:
            members = self.closure(pk)
        else:
            seen, stack = {pk}, [pk]
            while stack:
                m = stack.pop()
                if m in chosen:
                    continue
                for q in self.succ(m):
                    if q not in seen:
                        seen.add(q)
                        stack.append(q)
            members = seen
        total = 0
        for m in members:
            if m in chosen:
                continue
            moves = self.T(m)
            if not moves:
                return INF
            if m[0] == "plain":
                total += 1
                continue
            free = False
            for v in moves:
                there = (m, v) in paid
                if touched is not None:
                    touched[(m, v)] = there
                if there:
                    free = True
                    break
            if not free:
                total += 1
        return total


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
           paid, remaining: int, limit: int = 20000, deadline=None, any_set: bool = False):
    """The fewest further upgrades `{P: V}`, on top of `chosen` (upgrades already in the plan
    for this deployment, which stay as they are), that move `package` to one of `targets`
    (ascending newer releases) and leave rule 3's requirements holding; None when there is
    none. Further upgrades add at most `remaining` slots: a plain upgrade takes one, a
    non-plain `(P, V)` takes one unless `paid` (the non-plain upgrades already in the plan)
    holds it, and one `(P, V)` is paid once. Among the smallest sets the oldest target and the
    oldest versions of forced packages win. Raises SearchLimit after `limit` search nodes or
    past `deadline` (`time.monotonic()`; a Shared `releases` brings its own): that says nothing
    about the answer and is never remembered.

    When `releases` is a `Shared` made for `requires`, answers are remembered in it, found ones
    and proven "none"s alike, together with the `(P, V) in paid` questions they depended on, so
    equal questions from any caller (other deployments with the same inventory, the planner, the
    baseline, the service's check) cost one search. A "none" proven for `remaining` also holds
    for less; a found set holds for the `remaining` between its cost and the one it was found
    for.

    With `any_set` the answer is any such set (not the smallest, not the oldest versions): the
    question rule 4 asks. That is one pass of the search instead of the deepening that finds
    the smallest, and a set found for some `remaining` answers every larger one too."""
    if package in chosen or package not in running:
        return None
    shared = releases if isinstance(releases, Shared) and releases.requires is requires else None
    if deadline is None and shared is not None:
        deadline = shared.deadline
    if deadline is not None and time.monotonic() > deadline:
        raise SearchLimit("past the deadline")
    memo_key = None
    dead_for: dict = {}
    if shared is not None:
        memo_key = (tuple(sorted(running.items())), tuple(sorted(chosen.items())), package,
                    tuple(targets))
        for foot, answer, cost_of, proved, smallest in shared.memo.get(memo_key, ()):
            if all((k in paid) == there for k, there in foot.items()):
                if answer is None and remaining <= proved:
                    shared.hits += 1
                    return None
                if answer is not None and (smallest or any_set) and cost_of <= remaining <= proved:
                    shared.hits += 1
                    return dict(answer)
        shared.misses += 1
        dead_for = shared.dead.setdefault(memo_key[:2], {})
    touched: dict = {}                   # the (P, V) in paid questions the search asked
    base = {**running, **chosen}
    fixed = set(chosen)
    if shared is not None:
        least = shared.forced.get(memo_key[0])
        if least is None:
            least = shared.forced[memo_key[0]] = Forced(running, requires, releases)
    else:
        least = Forced(running, requires, releases)
    budget = [limit]
    failed: dict = {}          # state -> whether the failure was only for lack of depth

    newer_of: dict = {}
    repairs = shared.repairs if shared is not None else {}    # the options of a broken requirement

    def newer(pk):
        found = newer_of.get(pk)
        if found is None:
            if pk not in running:
                return ()
            keys = releases.get(pk, ())
            found = newer_of[pk] = list(keys[bisect.bisect_right(keys, running[pk]):]) \
                if isinstance(keys, (list, tuple)) else [v for v in keys if v > running[pk]]
        return found

    order = {pk: i for i, pk in enumerate(base)}
    incoming: dict = {}                  # requirements on a package from packages that stay
    for src, key in running.items():
        if src not in fixed:
            for j, (dst, low, high) in enumerate(requires.get((src, key), ())):
                incoming.setdefault(dst, []).append((order[src], j, src, low, high))

    def violations(after, changed):
        """What `_violations` finds, from the changed packages only, in the same order."""
        found = []
        for pk in changed:
            key = after[pk]
            for j, (dst, low, high) in enumerate(requires.get((pk, key), ())):
                there = after.get(dst)
                if there is None or not holds(there, low, high):
                    found.append((order[pk], j, pk, dst, low, high))
            for at, j, src, low, high in incoming.get(pk, ()):
                if src not in changed and not holds(key, low, high):
                    found.append((at, j, src, pk, low, high))
        found.sort()
        return [(src, dst, low, high) for _, _, src, dst, low, high in found]

    def cost(new) -> int:
        groups, total = set(), 0
        for pk, v in new.items():
            if pk[0] == "plain":
                total += 1
            else:
                if memo_key is not None and (pk, v) not in touched:
                    touched[(pk, v)] = (pk, v) in paid
                if (pk, v) not in paid and (pk, v) not in groups:
                    groups.add((pk, v))
                    total += 1
        return total

    def must_move(new: dict) -> int:
        """A lower bound on the slots the upgrades `new` still need: the plain packages, other
        than the changed ones, that a broken requirement forces to move (non-plain ones may be
        paid already, so they count nothing)."""
        changed = fixed | new.keys()
        forced = set()
        for src, dst, _, _ in violations({**base, **new}, changed):
            pk = dst if src in changed else src
            if pk not in changed and pk[0] == "plain":
                forced.add(pk)
        return len(forced)

    def search(new: dict, depth: int):
        """(solution or None, whether a deeper search could find more)."""
        state = (frozenset(new.items()), depth)
        if state in failed:
            return None, failed[state]
        if dead_for:
            for item in new.items():
                for foot, upto in dead_for.get(item, ()):
                    if remaining <= upto and all((k in paid) == there for k, there in foot.items()):
                        return None, False      # no valid set within the budget holds this upgrade
        budget[0] -= 1
        if budget[0] < 0:
            raise SearchLimit(f"more than {limit} nodes")
        if deadline is not None and budget[0] & 63 == 0 and time.monotonic() > deadline:
            raise SearchLimit("past the deadline")
        changed = fixed | new.keys()
        after = {**base, **new}
        broken = violations(after, changed)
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
                    at = (1, dst, running.get(dst), low, high)
                    found = repairs.get(at)
                    if found is None:
                        found = repairs[at] = [(dst, v) for v in newer(dst) if holds(v, low, high)]
                else:                                       # src must move to a release that
                    there = after[dst]                      # drops or satisfies the edge
                    at = (2, src, running[src], dst, there)
                    found = repairs.get(at)
                    if found is None:
                        found = repairs[at] = [
                            (src, v) for v in newer(src)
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

    def remember(answer):
        if memo_key is None:
            return
        entries = shared.memo.get(memo_key)
        if entries is None:
            if len(shared.memo) >= Shared.MEMO_KEYS:
                shared.memo.clear()
            entries = shared.memo[memo_key] = []
        price = cost(answer) if answer is not None else 0
        smallest = not any_set
        upto = ANY if (any_set and answer is not None) else remaining
        for i, (foot, there, cost_of, proved, was_smallest) in enumerate(entries):
            if foot == touched and (there is None) == (answer is None) and was_smallest == smallest:
                entries[i] = (foot, there if answer is None else answer, cost_of,
                              max(proved, upto), smallest)
                return
        if len(entries) < Shared.PER_KEY:
            entries.append((dict(touched), None if answer is None else dict(answer), price, upto,
                            smallest))

    if least.bound(package, fixed, paid, touched) > remaining:
        remember(None)                       # moving it drags along more than the slots left
        return None
    free = len(running) - len(fixed & running.keys())
    for depth in (range(free - 1, free) if any_set else range(0, free)):
        deeper = False
        for target in targets:
            new = {package: target}
            price = cost(new)
            if price > remaining:
                continue
            if price + must_move(new) > remaining:
                continue                      # the plain packages that must change cost one each
            found, more = search(new, depth)
            if found is not None:
                remember(found)
                return found
            if any_set and not more and memo_key is not None:   # searched to the end: none holds it
                dead_for.setdefault((package, target), []).append((dict(touched), remaining))
            deeper = deeper or more
        if not deeper:                            # every branch ended, none for want of depth
            break
    remember(None)
    return None
