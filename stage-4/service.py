"""Request handling for the Exposure service: routing, authentication, validation, the order
of checks of spec §4, idempotency (§12), durability and state transfer (§13).

`Service.handle` is transport-independent: it takes the parts of an HTTP request and returns
(status, body bytes). One lock serialises every request, and a request's state change and its
idempotency record are committed in a single transaction before `handle` returns.
"""
from __future__ import annotations

import bisect
import functools
import hashlib
import json
import sys
import threading
import time
from urllib.parse import parse_qsl, unquote

import baseline
from deps import Context, Forced, SearchLimit, Shared, bundle, valid
from state import State
from store import Store
from vers import ECOSYSTEMS, VersionError, inside, is_id, is_name, parse

try:  # the optimising planner is optional at import time; baseline.py is the safe fallback
    import planner as _planner
    _planner.plan  # noqa: B018
    _planner.Deployment, _planner.Advisory, _planner.Upgrade  # noqa: B018
except Exception:  # pylint: disable=broad-except
    _planner = None

try:  # the operations dashboard page (GET /dashboard)
    import dashboard as _dashboard
    _dashboard.page  # noqa: B018
except Exception:  # pylint: disable=broad-except
    _dashboard = None

MAX_DAY = 2 ** 63 - 1
_NONE = frozenset()
FORMAT = "exposure-state"
FORMAT_VERSION = 4                       # versions 1 to 3 are the earlier stages' formats
IMPORTABLE_VERSIONS = (1, 2, 3, 4)
LATE_DAYS = 14                           # how far behind the highest accepted day a scan may be
MAX_REQUIRES = 10
PLAN_SECONDS = 0.20                      # how long a plan request searches for proofs (rule 4)
GRACE_SECONDS = 0.08                     # what the baseline may still search after the planner failed
FILL_SECONDS = 0.04                      # how long filling the slots of an unproven plan may take
REQUEST_SECONDS = 0.45                   # a request's whole budget: past it a fill gets MIN_FILL only
MIN_FILL_SECONDS = 0.02
QUEUED_FILL_SECONDS = 0.008              # the fill of a request that waited its budget out in the queue
GIVE_UP_FILL_SECONDS = 0.08              # the fill of a plan whose rule 4 proof was given up
PROOF_UNTIL = 0.75                      # the longest a request goes on proving rule 4 (seconds after it arrived)


@functools.lru_cache(maxsize=65536)
def _planned_key(ecosystem, text):
    return parse(ecosystem, text)


class HttpError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class Invalid(Exception):
    """A request value that breaks the spec: 422 validation_failed."""


def refuse(status, code, message):
    return HttpError(status, code, message)


# ---- validation helpers --------------------------------------------------------------------

def is_int(value) -> bool:
    return type(value) is int  # bool is not an int here


def check_day(value) -> int:
    if not is_int(value) or value < 0 or value > MAX_DAY:
        raise Invalid("day must be an integer 0 or more")
    return value


def exact(body, names, optional=()):
    """`body` is an object with every field of `names` and no field beyond `names` and
    `optional`."""
    if not isinstance(body, dict):
        raise Invalid("body must be a JSON object")
    extra = set(body) - set(names) - set(optional)
    if extra:
        raise Invalid(f"unknown field {sorted(extra)[0]!r}")
    for name in names:
        if name not in body:
            raise Invalid(f"missing field {name!r}")


def check_ecosystem(body) -> str:
    """The ecosystem a record names; `plain` when it names none."""
    ecosystem = body.get("ecosystem", "plain")
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        raise Invalid("unknown ecosystem")
    return ecosystem


def check_windows(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 7:
        raise Invalid("windows must be a non-empty list")
    if not all(is_int(w) and 0 <= w <= 6 for w in value) or len(set(value)) != len(value):
        raise Invalid("windows must be distinct integers from 0 to 6")
    return list(value)


def check_criticality(value):
    if not is_int(value) or not 1 <= value <= 5:
        raise Invalid("criticality must be an integer from 1 to 5")
    return value


def check_text(value, what) -> str:
    if not isinstance(value, str) or not value:
        raise Invalid(f"{what} must be a non-empty string")
    return value


def check_version(ecosystem, value, what="version") -> tuple:
    try:
        return parse(ecosystem, value)
    except VersionError as err:
        raise Invalid(f"{what} is not a {ecosystem} version") from err


def validate_reset(body) -> dict:
    exact(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens, team_ids = [], set()
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise Invalid("teams and deployments must be lists")
    for team in body["teams"]:
        exact(team, ("team_id", "token"))
        if not is_id(team["team_id"]) or team["team_id"] in team_ids:
            raise Invalid("bad team_id")
        team_ids.add(team["team_id"])
        tokens.append(check_text(team["token"], "token"))
    for name in ("feed_token", "scanner_token", "ops_token"):
        tokens.append(check_text(body[name], name))
    if len(set(tokens)) != len(tokens):
        raise Invalid("tokens must be unique")
    seen = set()
    for dep in body["deployments"]:
        exact(dep, ("deployment_id", "team_id", "criticality", "windows"))
        if not is_id(dep["deployment_id"]) or dep["deployment_id"] in seen:
            raise Invalid("bad deployment_id")
        seen.add(dep["deployment_id"])
        if dep["team_id"] not in team_ids:
            raise Invalid("unknown team_id")
        check_criticality(dep["criticality"])
        check_windows(dep["windows"])
    return body


# ---- request bodies ------------------------------------------------------------------------

def check_range(ecosystem, item):
    """One range as §3 writes it, its bounds in `ecosystem`; the range as given."""
    exact(item, ("introduced", "fixed"))
    low = None if item["introduced"] is None else check_version(ecosystem, item["introduced"])
    high = None if item["fixed"] is None else check_version(ecosystem, item["fixed"])
    if low is not None and high is not None and not low < high:
        raise Invalid("introduced must be older than fixed")
    return {"introduced": item["introduced"], "fixed": item["fixed"]}


def check_requires(ecosystem, package, value):
    """The `requires` of a release: up to 10 requirements, each of another package of the
    ecosystem, at most one per package, as given."""
    if not isinstance(value, list) or len(value) > MAX_REQUIRES:
        raise Invalid(f"requires must be a list of at most {MAX_REQUIRES} requirements")
    clean, seen = [], set()
    for item in value:
        exact(item, ("package", "range"))
        name = item["package"]
        if not is_name(name) or name == package or name in seen:
            raise Invalid("a requirement names another package, once")
        seen.add(name)
        clean.append({"package": name, "range": check_range(ecosystem, item["range"])})
    return clean


def v_release(body):
    exact(body, ("package", "version", "day"), ("ecosystem", "requires"))
    ecosystem = check_ecosystem(body)
    if not is_name(body["package"]):
        raise Invalid("bad package name")
    check_version(ecosystem, body["version"])
    requires = check_requires(ecosystem, body["package"], body.get("requires", []))
    return {"t": "release", "ecosystem": ecosystem, "package": body["package"],
            "version": body["version"], "requires": requires, "day": check_day(body["day"])}


def v_yank(body):
    exact(body, ("package", "version", "day"), ("ecosystem",))
    ecosystem = check_ecosystem(body)
    if not is_name(body["package"]):
        raise Invalid("bad package name")
    check_version(ecosystem, body["version"])
    return {"t": "yank", "ecosystem": ecosystem, "package": body["package"],
            "version": body["version"], "day": check_day(body["day"])}


def v_advisory(body):
    exact(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
          ("ecosystem",))
    ecosystem = check_ecosystem(body)
    if not is_id(body["advisory_id"]) or not is_name(body["package"]):
        raise Invalid("bad advisory_id or package")
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise Invalid("ranges must hold 1 to 10 ranges")
    clean = [check_range(ecosystem, item) for item in ranges]
    severity, likelihood = body["severity"], body["likelihood"]
    if not is_int(severity) or not 0 <= severity <= 100:
        raise Invalid("severity must be an integer from 0 to 100")
    if not is_int(likelihood) or not 0 <= likelihood <= 1000:
        raise Invalid("likelihood must be an integer from 0 to 1000")
    return {"t": "advisory", "advisory_id": body["advisory_id"], "ecosystem": ecosystem,
            "package": body["package"], "ranges": clean, "severity": severity,
            "likelihood": likelihood, "day": check_day(body["day"])}


def v_exploited(body):
    exact(body, ("day",), ("since",))
    day = check_day(body["day"])
    event = {"t": "exploited", "day": day}
    if "since" in body:
        since = body["since"]
        if not is_int(since) or not 0 <= since <= day:
            raise Invalid("since must be an integer from 0 to day")
        event["since"] = since
    return event


def v_amendment(body, ecosystem):
    exact(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise Invalid("an amendment needs ranges or severity")
    event = {"t": "amendment", "day": check_day(body["day"])}
    if "ranges" in body:
        ranges = body["ranges"]
        if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
            raise Invalid("ranges must hold 1 to 10 ranges")
        event["ranges"] = [check_range(ecosystem, item) for item in ranges]
    if "severity" in body:
        severity = body["severity"]
        if not is_int(severity) or not 0 <= severity <= 100:
            raise Invalid("severity must be an integer from 0 to 100")
        event["severity"] = severity
    return event


def v_withdrawal(body):
    exact(body, ("day",))
    return {"t": "withdrawal", "day": check_day(body["day"])}


def v_acceptance(body):
    exact(body, ("deployment_id", "advisory_id", "until", "day"))
    if not is_id(body["deployment_id"]) or not is_id(body["advisory_id"]):
        raise Invalid("bad deployment_id or advisory_id")
    day = check_day(body["day"])
    until = check_day(body["until"])
    if until < day:
        raise Invalid("until must be a day not before day")
    return {"t": "acceptance", "deployment_id": body["deployment_id"],
            "advisory_id": body["advisory_id"], "until": until, "day": day}


def v_scan(body):
    exact(body, ("day", "packages"))
    packages, seen = [], set()
    if not isinstance(body["packages"], list):
        raise Invalid("packages must be a list")
    for item in body["packages"]:
        exact(item, ("package", "version"), ("ecosystem",))
        ecosystem = check_ecosystem(item)
        if not is_name(item["package"]):
            raise Invalid("bad package name")
        check_version(ecosystem, item["version"])
        if (ecosystem, item["package"]) in seen:
            raise Invalid("a package is listed twice")
        seen.add((ecosystem, item["package"]))
        packages.append([ecosystem, item["package"], item["version"]])
    return {"t": "scan", "day": check_day(body["day"]), "packages": packages}


def v_freeze(body):
    exact(body, ("deployment_id", "from", "until", "day"))
    if not is_id(body["deployment_id"]):
        raise Invalid("bad deployment_id")
    day, start, until = check_day(body["day"]), check_day(body["from"]), check_day(body["until"])
    if start < day:
        raise Invalid("from must be a day not before day")
    if until < start:
        raise Invalid("until must be a day not before from")
    return {"t": "freeze", "deployment_id": body["deployment_id"], "from": start,
            "until": until, "day": day}


def v_change(body):
    if not isinstance(body, dict):
        raise Invalid("body must be a JSON object")
    extra = set(body) - {"day", "criticality", "windows"}
    if extra:
        raise Invalid(f"unknown field {sorted(extra)[0]!r}")
    event = {"t": "change", "day": check_day(body.get("day"))}
    if "criticality" not in body and "windows" not in body:
        raise Invalid("a change needs criticality or windows")
    if "criticality" in body:
        event["criticality"] = check_criticality(body["criticality"])
    if "windows" in body:
        event["windows"] = check_windows(body["windows"])
    return event


def v_token(body):
    if not isinstance(body, dict):
        raise Invalid("body must be a JSON object")
    extra = set(body) - {"role", "team_id", "token", "day"}
    if extra:
        raise Invalid(f"unknown field {sorted(extra)[0]!r}")
    event = {"t": "token", "token": check_text(body.get("token"), "token"),
             "day": check_day(body.get("day"))}
    if ("role" in body) == ("team_id" in body):
        raise Invalid("name exactly one of role and team_id")
    if "role" in body:
        if body["role"] not in ("feed", "scanner") or not isinstance(body["role"], str):
            raise Invalid("role must be feed or scanner")
        event["role"] = body["role"]
    else:
        if not is_id(body["team_id"]):
            raise Invalid("bad team_id")
        event["team_id"] = body["team_id"]
    return event


def v_plan(body):
    exact(body, ("day", "slots"))
    slots = body["slots"]
    if not is_int(slots) or not 0 <= slots <= 1000:
        raise Invalid("slots must be an integer from 0 to 1000")
    return {"t": "plan", "day": check_day(body["day"]), "slots": slots}


# ---- routes --------------------------------------------------------------------------------
# name -> (method, caller kinds allowed)
ROUTES = {
    "release": ("POST", ("feed",)),
    "yank": ("POST", ("feed",)),
    "freeze": ("POST", ("team", "ops")),
    "advisory_create": ("POST", ("feed",)),
    "advisory_get": ("GET", ("ops",)),
    "exploited": ("POST", ("feed",)),
    "amendment": ("POST", ("feed",)),
    "withdrawal": ("POST", ("feed",)),
    "acceptance": ("POST", ("team", "ops")),
    "deployment_get": ("GET", ("team", "ops")),
    "scan": ("POST", ("scanner",)),
    "change": ("POST", ("ops",)),
    "exposures": ("GET", ("team", "ops")),
    "plan": ("POST", ("ops",)),
    "summary": ("GET", ("ops",)),
    "token": ("POST", ("ops",)),
}
VALIDATORS = {"release": v_release, "yank": v_yank, "freeze": v_freeze,
              "advisory_create": v_advisory, "exploited": v_exploited,
              "amendment": v_amendment, "withdrawal": v_withdrawal, "acceptance": v_acceptance,
              "scan": v_scan, "change": v_change, "token": v_token, "plan": v_plan}


ADVISORY_POSTS = {"exploited": "exploited", "amendments": "amendment",
                  "withdrawal": "withdrawal"}


def match_route(segments):
    """(route name, path id or None) for a path, or None."""
    n = len(segments)
    if n == 1:
        return {"releases": "release", "yanks": "yank", "freezes": "freeze",
                "advisories": "advisory_create", "exposures": "exposures",
                "plans": "plan", "summary": "summary", "tokens": "token",
                "acceptances": "acceptance"}.get(segments[0]), None
    if n == 2 and segments[0] == "advisories":
        return "advisory_get", segments[1]
    if n == 2 and segments[0] == "deployments":
        return "deployment_get", segments[1]
    if n == 3 and segments[0] == "advisories" and segments[2] in ADVISORY_POSTS:
        return ADVISORY_POSTS[segments[2]], segments[1]
    if n == 3 and segments[0] == "deployments" and segments[2] in ("scans", "changes"):
        return ("scan" if segments[2] == "scans" else "change"), segments[1]
    return None, None


def dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"))


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def parse_json(raw: bytes):
    def bad_constant(name):
        raise ValueError(name)
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=bad_constant)
    except (ValueError, UnicodeDecodeError, RecursionError) as err:
        raise Invalid("malformed JSON body") from err


def valid_key(key) -> bool:
    """Spec §12 limits only the length: 1 to 200 characters."""
    return key is not None and 1 <= len(key) <= 200


class Service:
    def __init__(self, data_dir: str):
        self.lock = threading.RLock()
        self.arrived = None                 # when the request being handled came in (monotonic)
        self._accepted_cache = None
        self.store = Store(data_dir)
        self.state: State | None = None
        self.idem: dict[tuple, tuple] = {}
        self._recover()

    # ---- durability --------------------------------------------------------------------

    def _recover(self) -> None:
        reset, events, idem = self.store.load()
        self.state = None
        if reset is not None:
            state = State(reset)
            for event in events:
                state.apply(event)
            state.floor, state.scan_floor, state.known_floor = self.store.load_floors()
            self.state = state
        self.idem = {(s, k): (p, h, st, r) for s, k, p, h, st, r in idem}

    def _commit(self, event, scope, key, path, bodyhash, status, text) -> None:
        """Persist, or rebuild the memory from disk and fail if the disk refuses."""
        try:
            self.store.commit(event, (scope, key, path, bodyhash, status, text))
        except Exception as err:  # pylint: disable=broad-except
            self._recover()
            raise refuse(500, "internal_error", "could not persist the change") from err
        self.idem[(scope, key)] = (path, bodyhash, status, text)

    # ---- entry point -------------------------------------------------------------------

    def handle(self, method, target, authorization, idem_key, raw):
        path, _, query = target.partition("?")
        arrived = time.monotonic()           # the time budget of a plan counts the wait for the lock
        try:
            with self.lock:
                self.arrived = arrived
                try:
                    return self._dispatch(method, path, query, authorization, idem_key, raw)
                finally:
                    self.arrived = None
        except HttpError as err:
            return self._error(err)
        except Invalid as err:
            return self._error(refuse(422, "validation_failed", str(err)))
        except Exception as err:  # pylint: disable=broad-except
            return self._error(refuse(500, "internal_error", f"{type(err).__name__}: {err}"))

    @staticmethod
    def _error(err: HttpError):
        body = {"error": {"code": err.code, "message": err.message}}
        return err.status, dumps(body).encode()

    def _dispatch(self, method, path, query, authorization, idem_key, raw):
        if path == "/health":
            if method != "GET":
                raise refuse(405, "method_not_allowed", "use GET")
            return 200, b'{"status":"ok"}'
        if path.startswith("/_test/"):
            return self._test_endpoint(method, path, raw)
        if path == "/dashboard":                       # served to anyone; the page asks for a token
            if method not in ("GET", "HEAD"):
                raise refuse(405, "method_not_allowed", "use GET")
            if _dashboard is None:
                raise refuse(404, "not_found", "no dashboard")
            page = _dashboard.page()
            return 200, page.encode("utf-8") if isinstance(page, str) else page
        caller = self._authenticate(authorization)
        segments = [unquote(s) for s in path[1:].split("/")] if path.startswith("/") else [""]
        route, path_id = (None, None) if "" in segments else match_route(segments)
        if route is None:
            raise refuse(404, "not_found", "no such route")
        want_method, kinds = ROUTES[route]
        if method != want_method:
            raise refuse(405, "method_not_allowed", f"use {want_method}")
        if caller[0] not in kinds:
            raise refuse(403, "forbidden", "this token may not make this call")
        if route in ("deployment_get", "scan", "change"):
            dep = self.state.deps.get(path_id)
            if dep is None or (caller[0] == "team" and dep.team_id != caller[1]):
                raise refuse(404, "not_found", "no such deployment")
        elif route in ("advisory_get", "exploited", "amendment", "withdrawal"):
            if path_id not in self.state.advs:
                raise refuse(404, "not_found", "no such advisory")
        if method == "GET":
            return self._get(route, caller, path_id, query)
        return self._post(route, caller, path_id, path, idem_key, raw)

    def _authenticate(self, authorization):
        token = None
        if authorization:
            parts = authorization.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1].strip()
        caller = self.state.tokens.get(token) if (self.state and token) else None
        if caller is None:
            raise refuse(401, "unauthenticated", "missing or unknown token")
        return caller

    # ---- reads -------------------------------------------------------------------------

    def _get(self, route, caller, path_id, query):
        state = self.state
        params = {}
        for name, value in parse_qsl(query, keep_blank_values=True):
            params.setdefault(name, value)
        if route == "advisory_get":
            return 200, dumps({"advisory": state.advs[path_id].record()}).encode()
        if route in ("deployment_get", "summary"):
            as_of = self._as_of(params)
            if route == "summary":
                known = self._known(params, as_of)
                return 200, dumps(state.summary() if as_of is None
                                  else state.summary_at(as_of, known)).encode()
            dep = state.deps[path_id]
            return 200, dumps({"deployment": dep.record() if as_of is None or as_of >= state.hw
                               else dep.record_at(as_of)}).encode()
        limit = 100
        if "limit" in params:
            text = params["limit"]
            if not (text.isascii() and text.isdigit() and len(text) <= 9) \
                    or not 1 <= int(text) <= 500:
                raise Invalid("limit must be an integer from 1 to 500")
            limit = int(text)
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or not is_id(parts[0]) or not is_id(parts[1]):
                raise Invalid("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        as_of = self._as_of(params)
        known = self._known(params, as_of)
        ecosystem = params.get("ecosystem")
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            raise Invalid("unknown ecosystem")
        team_id = caller[1] if caller[0] == "team" else None
        deployment_id = params.get("deployment_id")
        if deployment_id is not None:
            dep = state.deps.get(deployment_id)
            if dep is None or (team_id is not None and dep.team_id != team_id):
                raise refuse(404, "not_found", "no such deployment")
        rows, more = state.exposure_page(team_id, deployment_id, after, limit, ecosystem, as_of,
                                         known)
        return 200, dumps({"exposures": rows, "has_more": more}).encode()

    def _as_of(self, params):
        """The `as_of` day of a read: None without one, else a day from the first one the
        service can show to the highest accepted day."""
        text = params.get("as_of")
        if text is None:
            return None
        if not (text.isascii() and text.isdigit() and len(text) <= 18):
            raise Invalid("as_of must be a day")
        day = int(text)
        if not self.state.floor <= day <= self.state.hw:
            raise Invalid("as_of must be a day from "
                          f"{self.state.floor} to the highest accepted day")
        return day

    def _known(self, params, as_of):
        """The `known` day of a read: None without one, else a day from `as_of` (and from the
        first day the service can show) to the highest accepted day; needs `as_of`."""
        text = params.get("known")
        if text is None:
            return None
        if as_of is None:
            raise Invalid("known needs as_of")
        if not (text.isascii() and text.isdigit() and len(text) <= 18):
            raise Invalid("known must be a day")
        day = int(text)
        state = self.state
        if not max(as_of, state.known_floor) <= day <= state.hw:
            raise Invalid(f"known must be a day from {max(as_of, state.known_floor)} to the "
                          "highest accepted day")
        return day

    # ---- writes ------------------------------------------------------------------------

    def _post(self, route, caller, path_id, path, idem_key, raw):
        state = self.state
        body = parse_json(raw)
        event = v_amendment(body, state.advs[path_id].ecosystem) if route == "amendment" \
            else VALIDATORS[route](body)
        if not valid_key(idem_key):
            raise Invalid("Idempotency-Key must be 1 to 200 characters")
        scope = caller[0] if caller[0] != "team" else "team:" + caller[1]
        bodyhash = hashlib.sha256(canonical(body).encode()).hexdigest()
        known = self.idem.get((scope, idem_key))
        if known is not None:
            if known[0] == path and known[1] == bodyhash:
                return known[2], known[3].encode()
            raise refuse(409, "idempotency_key_reuse",
                         "this Idempotency-Key was used for a different request")
        try:
            if event["day"] < state.hw and not (
                    route == "scan" and event["day"] >= max(state.hw - LATE_DAYS, state.scan_floor)):
                raise refuse(409, "stale_time", "day is lower than the highest accepted day")
            if path_id is not None:
                key = "deployment_id" if route in ("scan", "change") else "advisory_id"
                event[key] = path_id
            status, make = getattr(self, "_do_" + route)(event, caller)
        except HttpError as err:
            if err.status >= 500:
                raise
            text = dumps({"error": {"code": err.code, "message": err.message}})
            self._commit(None, scope, idem_key, path, bodyhash, err.status, text)
            return err.status, text.encode()
        try:
            state.apply(event)
            text = dumps(make())
        except Exception as err:  # pylint: disable=broad-except
            self._recover()
            raise refuse(500, "internal_error", f"could not apply the change: {err}") from err
        self._commit(event, scope, idem_key, path, bodyhash, status, text)
        return status, text.encode()

    # each _do_* checks the state-dependent refusals and returns (status, response builder)

    def _do_release(self, event, caller):
        pk = (event["ecosystem"], event["package"])
        if parse(pk[0], event["version"]) in self.state.rel_text.get(pk, ()):
            raise refuse(409, "already_released", "this package version is already released")
        return 201, lambda: {"release": {"ecosystem": pk[0], "package": pk[1],
                                         "version": event["version"], "day": event["day"],
                                         "requires": event["requires"]}}

    def _do_yank(self, event, caller):
        state = self.state
        pk = (event["ecosystem"], event["package"])
        key = parse(pk[0], event["version"])
        if key not in state.rel_text.get(pk, ()):
            raise refuse(409, "unknown_release", "this version has not been released")
        if key in state.yanked.get(pk, ()):
            raise refuse(409, "already_yanked", "this release is already yanked")
        return 200, lambda: {"yank": {"ecosystem": pk[0], "package": pk[1],
                                      "version": state.rel_text[pk][key], "day": event["day"]}}

    def _do_freeze(self, event, caller):
        dep = self.state.deps.get(event["deployment_id"])
        if dep is None or (caller[0] == "team" and dep.team_id != caller[1]):
            raise refuse(404, "not_found", "no such deployment")
        return 201, lambda: {"freeze": {"deployment_id": event["deployment_id"],
                                        "from": event["from"], "until": event["until"],
                                        "day": event["day"]}}

    def _do_advisory_create(self, event, caller):
        if event["advisory_id"] in self.state.advs:
            raise refuse(409, "already_exists", "this advisory_id exists")
        return 201, lambda: {"advisory": self.state.advs[event["advisory_id"]].record()}

    def _live_advisory(self, event):
        adv = self.state.advs[event["advisory_id"]]
        if adv.withdrawn_day is not None:
            raise refuse(409, "withdrawn", "this advisory is withdrawn")
        return adv

    def _do_exploited(self, event, caller):
        adv = self._live_advisory(event)
        if event.get("since", adv.published_day) < adv.published_day:
            raise refuse(409, "before_publication", "since is before the advisory was published")
        if adv.exploited_day is not None:
            raise refuse(409, "already_exploited", "this advisory is already flagged")
        return 200, lambda: {"advisory": adv.record()}

    def _do_amendment(self, event, caller):
        adv = self._live_advisory(event)
        return 200, lambda: {"advisory": adv.record()}

    def _do_withdrawal(self, event, caller):
        adv = self._live_advisory(event)
        return 200, lambda: {"advisory": adv.record()}

    def _do_acceptance(self, event, caller):
        state = self.state
        dep = state.deps.get(event["deployment_id"])
        if dep is None or (caller[0] == "team" and dep.team_id != caller[1]):
            raise refuse(404, "not_found", "no such deployment")
        if (event["deployment_id"], event["advisory_id"]) not in state.exp:
            raise refuse(409, "not_exposed", "the deployment has no open exposure to this advisory")
        return 201, lambda: {"acceptance": {
            "deployment_id": event["deployment_id"], "advisory_id": event["advisory_id"],
            "from": event["day"], "until": event["until"]}}

    def _do_scan(self, event, caller):
        for ecosystem, package, version in event["packages"]:
            if parse(ecosystem, version) not in self.state.rel_text.get((ecosystem, package), ()):
                raise refuse(409, "unknown_release",
                             f"{ecosystem} {package} {version} is not released")
        return 200, lambda: {"deployment": self.state.deps[event["deployment_id"]].record()}

    def _do_change(self, event, caller):
        return 200, lambda: {"deployment": self.state.deps[event["deployment_id"]].record()}

    def _do_token(self, event, caller):
        state = self.state
        if "team_id" in event and event["team_id"] not in state.team_token:
            raise refuse(404, "not_found", "no such team")
        if event["token"] in state.held:
            raise refuse(409, "token_taken", "this token is or was held by a caller")
        who = {"role": event["role"]} if "role" in event else {"team_id": event["team_id"]}
        return 200, lambda: {"token": {**who, "day": event["day"]}}

    def _do_plan(self, event, caller):
        day, slots = event["day"], event["slots"]
        if day in self.state.plans:
            raise refuse(409, "already_planned", "this day already has a plan")
        upgrades = [(d, pk, key, self.state.rel_text[pk][key])
                    for d, pk, key in self._make_plan(day, slots)]
        event["upgrades"] = [[d, pk[0], pk[1], text] for d, pk, _, text in upgrades]
        return 201, lambda: {"plan": {"day": day, "slots": slots, "upgrades": [
            {"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": text}
            for d, pk, _, text in upgrades]}}

    # ---- planning ----------------------------------------------------------------------

    def _shared(self, deadline) -> Shared:
        """The releases of one plan request (ascending keys, yanked ones not offered), with the
        memo and deadline the planner, the baseline and the check share."""
        state = self.state
        releases = {}
        for pk, keys in state.rel_sorted.items():
            gone = state.yanked.get(pk)
            releases[pk] = tuple(k for k in keys if k not in gone) if gone else tuple(keys)
        return Shared(releases, state.req, deadline)

    def _unreported(self, day) -> set:
        """The deployments whose last planned upgrades, from the plans of days `day - 7` to
        `day - 1`, have not been carried out: the latest plan in that window that lists the
        deployment names packages that are all still installed, in the latest scan, at a version
        strictly older (by the ecosystem's order) than planned. A package that is missing, or
        at the planned version or a newer one, disqualifies the deployment. Computed from the
        stored plans and the scans only, so it is the same after a restart or an import. The
        planner uses it to rank only."""
        state = self.state
        latest: dict = {}
        for when in range(max(day - 7, 0), day):
            plan = state.plans.get(when)
            if plan is None:
                continue
            listed: dict = {}
            for dep_id, ecosystem, package, text in plan[1]:
                listed.setdefault(dep_id, []).append((ecosystem, package, text))
            latest.update(listed)          # a later plan replaces the deployment's earlier one
        out = set()
        for dep_id, packages in latest.items():
            dep = state.deps.get(dep_id)
            if dep is None:
                continue
            for ecosystem, package, text in packages:
                held = dep.pkgs.get((ecosystem, package))
                if held is None or not held[1] < _planned_key(ecosystem, text):
                    break
            else:
                out.add(dep_id)
        return out

    def _planner_inputs(self, mod, day, shared):
        """The planner's view of the state on `day`: deployments frozen on that day, and their
        fix_by pairs, are left out; yanked releases are not offered."""
        state = self.state
        deployments = {i: mod.Deployment(d.criticality, tuple(d.windows),
                                         {pk: pv[1] for pk, pv in d.pkgs.items()})
                       for i, d in state.deps.items() if not d.frozen_on(day)}
        advisories = {i: mod.Advisory(a.pk, a.ranges_t, a.severity, a.likelihood,
                                      a.exploited_day)
                      for i, a in state.advs.items() if a.withdrawn_day is None}
        fix_by = state.fix_by          # read-only for the planner
        accepted = self._accepted(day)
        if len(deployments) < len(state.deps) or accepted:
            fix_by = {pair: due for pair, due in fix_by.items()
                      if pair[0] in deployments and pair not in accepted}
        return deployments, shared, advisories, fix_by, state.req

    def _accepted(self, day) -> set:
        """The open exposures accepted on `day`: rule 4 does not count them, and the planner
        is not told of them."""
        state = self.state
        if not state.acc:
            return _NONE
        found = self._accepted_cache
        if found is None or found[0] != (day, state.seq):
            found = self._accepted_cache = ((day, state.seq), state.accepted_pairs(day))
        return found[1]

    def _run_planner(self, mod, day, slots, shared):
        out = mod.plan(day, slots, *self._planner_inputs(mod, day, shared))
        return [(u.deployment_id, tuple(u.package), tuple(u.version)) for u in out]

    def _make_plan(self, day, slots):
        """The plan of `day`: the planner's, when it passes the checks of rules 3 and 4; else the
        baseline's. Every proof (`deps.bundle`) of the request shares one memo and a deadline
        of PLAN_SECONDS from the arrival of the request. Rule 4 is mandatory: a plan that takes
        fewer slots than it has is returned only once no upgrade set of one deployment that
        rule 3 allows would close an exposure (proved by search to the end, never by a time or
        node limit). When the deadline comes first, the plan is filled to all its slots with
        upgrades rule 3 allows if that is possible (a full plan satisfies rule 4); else the
        search goes on, past the deadline, and the response is slow (see `_finish`)."""
        now = time.monotonic()
        started = min(now, self.arrived) if self.arrived is not None else now
        shared = self._shared(started + PLAN_SECONDS)
        shared.unreported = self._unreported(day)
        if now > started + PLAN_SECONDS:
            # the request waited out its budget in the queue: a short fill may reach every slot
            filled = self._fill(day, slots, [], started, QUEUED_FILL_SECONDS)
            if self._is_full(day, slots, filled):
                return filled
            shared.deadline = now + PLAN_SECONDS               # else it gets a budget of its own
        verdict = False
        if _planner is not None:
            try:
                plan = self._run_planner(_planner, day, slots, shared)
                verdict = self._verify_plan(day, slots, plan, shared)
                if verdict is not False:
                    return plan if verdict else self._finish(day, slots, plan, shared, started)
                self._warn(f"planner broke rule 3 or 4 on day {day} (slots {slots}); "
                           "using the baseline policy")
            except Exception as err:  # pylint: disable=broad-except
                self._warn(f"planner raised {type(err).__name__}: {err} on day {day}; "
                           "using the baseline policy")
        else:
            self._warn("planner module unavailable; using the baseline policy")
        if shared.deadline is not None:
            shared.deadline = max(shared.deadline, time.monotonic() + GRACE_SECONDS)
        plan = self._run_planner(baseline, day, slots, shared)
        if self._verify_plan(day, slots, plan, shared) is None:
            return self._finish(day, slots, plan, shared, started)
        return plan

    def _is_full(self, day, slots, plan) -> bool:
        tally = self._tally(day, slots, plan)
        return tally is not None and tally[2] == slots

    def _finish(self, day, slots, plan, shared, arrived):
        """`plan` (rules 1 to 3 hold, rule 4 not settled before the deadline) made right: first a
        short fill to every slot; if that falls short, the proof goes on without the deadline
        (node budgets growing, until PROOF_UNTIL seconds after the request arrived), and every witness it finds, a set of
        upgrades of one deployment that rule 3 allows and that closes an exposure, joins the
        plan, until none is left. Only when that proof itself runs out of nodes and time is
        the plan returned unproven (logged)."""
        filled = self._fill(day, slots, plan, None)
        if self._is_full(day, slots, filled):
            return filled
        shared.deadline = max(arrived + PROOF_UNTIL, time.monotonic() + 0.1)
        limit = 20000
        plan = list(filled)
        while True:
            tally = self._tally(day, slots, plan)
            if tally is None:
                return list(filled)
            chosen, groups, cost = tally
            if cost == slots:
                return plan
            status, found = self._witness(day, slots - cost, chosen, groups, shared, limit)
            if status == "none":
                return plan
            if status == "witness":
                dep_id, changes = found
                plan.extend((dep_id, pk, key) for pk, key in changes.items())
                continue
            if shared.expired():
                self._warn(f"rule 4 not settled on day {day} (slots {slots}) within "
                           f"{PROOF_UNTIL} s; filling the slots rule 3 allows")
                return self._fill(day, slots, plan, None, GIVE_UP_FILL_SECONDS)
            limit = min(limit * 4, 20_000_000)

    @staticmethod
    def _warn(message: str) -> None:
        print(f"[plan-fallback] {message}", file=sys.stderr, flush=True)

    def _tally(self, day, slots, plan):
        """(chosen {deployment: {P: V}}, paid non-plain (P, V) set, slots taken), or None when
        the plan breaks rule 1, 2 or the slot count: a deployment closed, frozen or not
        running the package, a release unknown, yanked or not newer, an upgrade twice."""
        state = self.state
        seen, groups, cost = set(), set(), 0
        chosen: dict[str, dict] = {}
        for dep_id, pk, key in plan:
            dep = state.deps.get(dep_id)
            if dep is None or day % 7 not in dep.windows or dep.frozen_on(day):
                return None
            running = dep.pkgs.get(pk)
            if running is None or key not in state.rel_text.get(pk, ()) \
                    or key in state.yanked.get(pk, ()) or not key > running[1]:
                return None
            if (dep_id, pk) in seen:
                return None
            seen.add((dep_id, pk))
            chosen.setdefault(dep_id, {})[pk] = key
            if pk[0] == "plain":
                cost += 1
            elif (pk, key) not in groups:
                groups.add((pk, key))
                cost += 1
        return (chosen, groups, cost) if cost <= slots else None

    def _verify_plan(self, day, slots, plan, shared):
        """Rules 3 and 4 of §1 as stages 2 and 3 state them, checked on their own: slots are
        counted as stage 2 says (an upgrade of a plain package takes a slot of its own,
        upgrades of one other package to one version share one), and one deployment's
        upgrades are carried out together, so every requirement of and on an upgraded
        package must hold. A plan that takes fewer slots than it has must leave no set of
        upgrades of one deployment, which rule 3 allows, that would close an exposure.
        True: the plan is right. False: it breaks a rule. None: rules 1 to 3 hold and rule 4
        could not be settled in time."""
        tally = self._tally(day, slots, plan)
        if tally is None:
            return False
        chosen, groups, cost = tally
        state = self.state
        if state.req:
            for dep_id, changes in chosen.items():
                if not valid(self._running(dep_id), changes, state.req):
                    return False
        if cost == slots:
            return True
        status, _ = self._witness(day, slots - cost, chosen, groups, shared)
        return {"none": True, "witness": False}.get(status)

    def _running(self, dep_id) -> dict:
        return {pk: value[1] for pk, value in self.state.deps[dep_id].pkgs.items()}

    def _witness(self, day, remaining, chosen, groups, shared, limit=20000):
        """Whether some set of upgrades of one deployment, which rule 3 lets join the plan
        together and which fits in `remaining` slots, would close an open exposure:
        ("witness", (deployment, {P: V})) with a set, ("none", None) when every exposure was
        searched through, ("unknown", None) when the deadline or the node limit stopped the
        search first (that says nothing about what it did not reach). The exposures of one
        deployment to one package are asked together: a set closes one of them when it moves
        the package to a release outside the ranges of one of their advisories."""
        state = self.state
        skip = self._accepted(day)
        closing: dict[tuple, tuple] = {}          # (advisory, running key) -> releases that close it
        unknown = False
        for dep_id, held in state.dep_exp.items():
            if shared.expired():
                return "unknown", None
            dep = state.deps[dep_id]
            if day % 7 not in dep.windows or dep.frozen_on(day):
                continue
            mine = chosen.get(dep_id)
            wanted: dict[tuple, list] = {}
            for adv_id, exposure in held.items():
                if (dep_id, adv_id) in skip:
                    continue
                pk = (exposure.ecosystem, exposure.package)
                if mine and pk in mine:
                    continue
                running = dep.pkgs[pk][1]
                found = closing.get((adv_id, running))
                if found is None:
                    keys = shared.get(pk, ())
                    ranges = state.advs[adv_id].ranges_t
                    found = closing[(adv_id, running)] = tuple(
                        k for k in keys[bisect.bisect_right(keys, running):] if not inside(k, ranges))
                if found:
                    wanted.setdefault(pk, []).append(found)
            if not wanted:
                continue
            run = self._running(dep_id)
            least = None
            if state.req:
                sig = tuple(sorted(run.items()))
                least = shared.forced.get(sig)
                if least is None:
                    least = shared.forced[sig] = Forced(run, state.req, shared)
            context = None
            at = {pk: i for i, pk in enumerate(run)}
            # last packages first: what cannot move there rules out what needs it, later
            for pk, lists in sorted(wanted.items(), key=lambda item: -at[item[0]]):
                targets = lists[0] if len(lists) == 1 else tuple(sorted(set().union(*lists)))
                if least is not None and least.bound(pk, mine or {}, groups) > remaining:
                    continue          # moving it drags along more than the slots left
                if not state.req:
                    for key in targets:
                        if pk[0] == "plain" or (pk, key) in groups or remaining >= 1:
                            return "witness", (dep_id, {pk: key})
                    continue
                for key in targets:
                    price = 1 if pk[0] == "plain" or (pk, key) not in groups else 0
                    if price > remaining:
                        continue
                    if context is None:
                        context = Context(run, state.req)
                    if context.valid({**(mine or {}), pk: key}):
                        return "witness", (dep_id, {pk: key})
                try:
                    found = bundle(run, mine or {}, pk, targets, shared, state.req, groups,
                                   remaining, limit=limit, any_set=True)
                    if found is not None:
                        return "witness", (dep_id, found)
                except SearchLimit:
                    if shared.expired():
                        return "unknown", None
                    unknown = True
        return ("unknown", None) if unknown else ("none", None)

    def _fill(self, day, slots, plan, started=None, fixed=None):
        """`plan` with upgrades added, while slots remain, that rule 3 lets join it: first ones
        that close an open exposure, then ones that open none (a release outside every
        advisory range of its package). Used when the rule 4 proof timed out: a plan that
        takes all its slots cannot be faulted for leaving one unused."""
        state = self.state
        tally = self._tally(day, slots, plan)
        if tally is None:
            return plan
        chosen, groups, cost = tally
        out = list(plan)
        now = time.monotonic()
        until = now + FILL_SECONDS
        if started is not None:
            until = min(until, started + REQUEST_SECONDS)
        until = max(until, now + MIN_FILL_SECONDS)
        if fixed is not None:
            until = now + fixed
        contexts: dict[str, Context] = {}

        def try_add(dep_id, pk, targets) -> bool:
            nonlocal cost
            mine = chosen.get(dep_id, {})
            if pk in mine:
                return False
            for key in targets:
                price = 1 if pk[0] == "plain" or (pk, key) not in groups else 0
                if cost + price > slots:
                    continue
                if state.req:
                    if dep_id not in contexts:
                        contexts[dep_id] = Context(self._running(dep_id), state.req)
                    if not contexts[dep_id].valid({**mine, pk: key}):
                        continue
                chosen.setdefault(dep_id, {})[pk] = key
                if pk[0] != "plain":
                    groups.add((pk, key))
                cost += price
                out.append((dep_id, pk, key))
                return True
            return False

        def releases_after(pk, running):
            keys = state.rel_sorted.get(pk, ())
            gone = state.yanked.get(pk)
            return [k for k in keys[bisect.bisect_right(keys, running):] if not gone or k not in gone]

        skip = self._accepted(day)
        for count, ((dep_id, adv_id), exposure) in enumerate(state.exp.items()):
            if cost >= slots or (count & 63 == 63 and time.monotonic() > until):
                break
            if (dep_id, adv_id) in skip:
                continue
            dep = state.deps[dep_id]
            if day % 7 not in dep.windows or dep.frozen_on(day):
                continue
            pk = (exposure.ecosystem, exposure.package)
            ranges = state.advs[adv_id].ranges_t
            try_add(dep_id, pk, [k for k in releases_after(pk, dep.pkgs[pk][1])
                                 if not inside(k, ranges)])
        if cost < slots:
            ranges_of: dict = {}
            for dep_id, dep in state.deps.items():
                if cost >= slots or time.monotonic() > until:
                    break
                if day % 7 not in dep.windows or dep.frozen_on(day):
                    continue
                for pk, value in dep.pkgs.items():
                    if cost >= slots:
                        break
                    if pk not in ranges_of:
                        ranges_of[pk] = [state.advs[i].ranges_t for i in state.adv_by_pkg.get(pk, ())
                                         if state.advs[i].withdrawn_day is None]
                    try_add(dep_id, pk, [k for k in releases_after(pk, value[1])
                                         if not any(inside(k, r) for r in ranges_of[pk])])
        return out

    # ---- test endpoints ----------------------------------------------------------------

    def _test_endpoint(self, method, path, raw):
        if path == "/_test/reset" and method == "POST":
            return self._reset(raw)
        if path == "/_test/export" and method == "GET":
            return 200, self._export().encode()
        if path == "/_test/import" and method == "POST":
            return self._import(raw)
        raise refuse(404, "not_found", "no such route")

    def _reset(self, raw):
        body = validate_reset(parse_json(raw))
        state = State(body)
        self.store.replace_all(body, [], [])
        self.state, self.idem = state, {}
        return 204, b""

    def _document_core(self):
        reset, events, idem = self.store.load()
        state = self.state
        return {"format": FORMAT, "version": FORMAT_VERSION, "reset": reset, "events": events,
                "idempotency": [list(r) for r in idem],
                "highest_day": state.hw if state else 0,
                "as_of_floor": state.floor if state else 0,
                "scan_floor": state.scan_floor if state else 0,
                "known_floor": state.known_floor if state else 0,
                "exposures": state.export_exposures() if state else []}

    def _export(self) -> str:
        with self.lock:
            core = self._document_core()
            core["digest"] = hashlib.sha256(canonical(core).encode()).hexdigest()
            return dumps(core)

    def _import(self, raw):
        try:
            doc = parse_json(raw)
            if not isinstance(doc, dict):
                raise Invalid("not an export")
            digest = doc.pop("digest", None)
            if not isinstance(digest, str) or \
                    hashlib.sha256(canonical(doc).encode()).hexdigest() != digest:
                raise Invalid("digest mismatch")
            version = doc.get("version")
            fields = {"format", "version", "reset", "events", "idempotency", "highest_day",
                      "exposures"}
            if version in (3, 4):
                fields.add("as_of_floor")
            if version == 4:
                fields.update(("scan_floor", "known_floor"))
            if doc.get("format") != FORMAT or type(version) is not int \
                    or version not in IMPORTABLE_VERSIONS or set(doc) != fields:
                raise Invalid("unknown document")
            events, idem = doc["events"], doc["idempotency"]
            if not isinstance(events, list) or not isinstance(idem, list):
                raise Invalid("bad lists")
            state = None
            if doc["reset"] is not None:
                state = State(validate_reset(doc["reset"]))
                for event in events:
                    if not isinstance(event, dict):
                        raise Invalid("bad event")
                    state.apply(event)
            elif events:
                raise Invalid("events without a reset")
            seen = set()
            for row in idem:
                if not (isinstance(row, list) and len(row) == 6
                        and all(isinstance(row[i], str) for i in (0, 1, 2, 3, 5))
                        and is_int(row[4])) or (row[0], row[1]) in seen:
                    raise Invalid("bad idempotency record")
                seen.add((row[0], row[1]))
            # older exports list exposures without `via` (stage 2) and without `ecosystem` too
            # (stage 1); reads of the past start at the day an older export ended
            shape = {1: (False, False, False), 2: (True, False, False), 3: (True, True, False),
                     4: (True, True, True)}[version]
            highest = state.hw if state else 0
            if highest != doc["highest_day"] or \
                    (state.export_exposures(*shape) if state else []) != doc["exposures"]:
                raise Invalid("document disagrees with its own events")
            floors = (doc["as_of_floor"] if version >= 3 else highest,
                      doc["scan_floor"] if version == 4 else highest,
                      doc["known_floor"] if version == 4 else highest)
            if not all(is_int(floor) and 0 <= floor <= highest for floor in floors):
                raise Invalid("bad floor")
            if state is not None:
                state.floor, state.scan_floor, state.known_floor = floors
        except Invalid:
            raise
        except Exception as err:  # pylint: disable=broad-except
            raise Invalid(f"unusable document: {type(err).__name__}") from err
        self.store.replace_all(doc["reset"], events, idem, floors) if doc["reset"] is not None \
            else self._clear()
        self.state = state
        self.idem = {(r[0], r[1]): (r[2], r[3], r[4], r[5]) for r in idem}
        return 204, b""

    def _clear(self):
        db = self.store.db
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM events")
        db.execute("DELETE FROM idem")
        db.execute("DELETE FROM meta")
        db.execute("COMMIT")
