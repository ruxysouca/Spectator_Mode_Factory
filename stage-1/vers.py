"""Versions, ranges, names and the other small rules of spec §3, with exact integer arithmetic."""
from __future__ import annotations

import re

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

V = tuple  # (major, minor, patch)

# severity floor -> days to fix (spec §9)
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def parse_version(text) -> tuple | None:
    """A version as a tuple of ints, or None when `text` is not a version."""
    if not isinstance(text, str):
        return None
    found = VERSION_RE.fullmatch(text)
    if found is None:
        return None
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def render(version: tuple) -> str:
    """The canonical text of a parsed version."""
    return f"{version[0]}.{version[1]}.{version[2]}"


def is_name(text) -> bool:
    return isinstance(text, str) and NAME_RE.fullmatch(text) is not None


def is_id(text) -> bool:
    return isinstance(text, str) and ID_RE.fullmatch(text) is not None


def inside(version: tuple, ranges) -> bool:
    """Whether `version` lies inside any (introduced, fixed) pair of `ranges` (spec §3)."""
    for introduced, fixed in ranges:
        if (introduced is None or version >= introduced) and (fixed is None or version < fixed):
            return True
    return False


def fix_days(severity: int) -> int:
    """Days from opening to the fix-by day (spec §9)."""
    for floor, days in BANDS:
        if severity >= floor:
            return days
    return 180
