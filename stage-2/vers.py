"""Versions of the four ecosystems (stage 2), ranges, names and the other small rules of spec
§3. `parse` turns a version text into a key; keys of one ecosystem compare in that ecosystem's
order, and two versions are the same version exactly when their keys are equal."""
from __future__ import annotations

import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"                  # a number
_NUM_RE = re.compile(_N)
_ID = r"[0-9A-Za-z-]+"
PLAIN_RE = re.compile(rf"({_N})\.({_N})\.({_N})")
WREN_RE = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_ID}(?:\.{_ID})*))?(?:\+{_ID}(?:\.{_ID})*)?")
HERON_RE = re.compile(
    rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
CRANE_RE = re.compile(r"(?:(" + _N + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")
DIGITS_TOO_LONG = re.compile(r"[0-9]{10}")

_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_WEIGHT = {"~": -1, ".": 1000, "+": 1001}     # letters weigh their code point (< 1000)
_CRANE_END = ((0,), 0)                               # end of a part: after `~`, before letters

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


class VersionError(ValueError):
    """Text that is not a version of its ecosystem."""


def _plain(text):
    found = PLAIN_RE.fullmatch(text)
    if found is None:
        raise VersionError(text)
    return (int(found[1]), int(found[2]), int(found[3]))


def _wren(text):
    found = WREN_RE.fullmatch(text)
    if found is None:
        raise VersionError(text)
    core = (int(found[1]), int(found[2]), int(found[3]))
    if found[4] is None:
        return (core, 1, ())
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():             # ASCII only: the regex admits no other digit
            if _NUM_RE.fullmatch(identifier) is None:
                raise VersionError(text)
            identifiers.append((1, int(identifier)))     # numeric: newer than alphanumeric
        else:
            identifiers.append((0, identifier))
    return (core, 0, tuple(identifiers))


def _heron(text):
    found = HERON_RE.fullmatch(text)
    if found is None:
        raise VersionError(text)
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:      # a shorter release is followed by zeros
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return (int(epoch or 0), tuple(numbers), _SUFFIX_RANK[kind], int(n or 0))


def _crane_part(text):
    runs = []
    for letters, digits in RUN_RE.findall(text):
        if letters or digits:
            runs.append((tuple(_CRANE_WEIGHT.get(c, ord(c)) for c in letters) + (0,),
                         int(digits or 0)))
    runs.append(_CRANE_END)
    return tuple(runs)


def _crane(text):
    found = CRANE_RE.fullmatch(text)
    if found is None or DIGITS_TOO_LONG.search(text):
        raise VersionError(text)
    return (int(found[1] or 0), _crane_part(found[2]), _crane_part(found[3] or "0"))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(ecosystem: str, text) -> tuple:
    """The comparable key of version `text` of `ecosystem`; VersionError when it is not one
    (not a string, longer than 64 characters, or outside the ecosystem's grammar)."""
    parser = _PARSERS.get(ecosystem)
    if parser is None or not isinstance(text, str) or len(text) > LONGEST:
        raise VersionError(text)
    return parser(text)


def try_parse(ecosystem: str, text):
    """Like `parse`, but None for text that is not a version."""
    try:
        return parse(ecosystem, text)
    except VersionError:
        return None


def is_name(text) -> bool:
    return isinstance(text, str) and NAME_RE.fullmatch(text) is not None


def is_id(text) -> bool:
    return isinstance(text, str) and ID_RE.fullmatch(text) is not None


def inside(key, ranges) -> bool:
    """Whether version `key` lies inside any (introduced, fixed) pair of `ranges` (spec §3);
    the bounds are keys of the same ecosystem or None."""
    for introduced, fixed in ranges:
        if (introduced is None or key >= introduced) and (fixed is None or key < fixed):
            return True
    return False


def fix_days(severity: int) -> int:
    """Days from opening to the fix-by day (spec §9)."""
    for floor, days in BANDS:
        if severity >= floor:
            return days
    return 180


# Stage-1 helpers, kept until every caller names an ecosystem.
def parse_version(text):
    """The key of a plain version, or None."""
    return try_parse("plain", text)


def render(version: tuple) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"
