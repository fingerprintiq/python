"""Removes secrets and IDs from a path before it leaves your server.

The API does the same to what it stores. Keep in step with
packages/server/src/paths.ts: both are tested against the same cases (paths.json).
"""

from __future__ import annotations

import re
from urllib.parse import unquote

REDACTED = "[redacted]"

_JWT = re.compile(r"eyJ[\w-]{5,}\.[\w.-]*", re.ASCII)
_EMAIL = re.compile(r"[^\s@/]+@[^\s@/]+\.[a-z]{2,}", re.IGNORECASE)
_PUBLIC_ADDRESS = re.compile(r"0x[0-9a-f]{40}", re.IGNORECASE)
# The segment after one of these is usually a one-time code.
_SECRET_PARENT = re.compile(
    r"(?:^|[-_])(?:token|reset|invit(?:e|es|ation|ations)|verify|verification"
    r"|confirm|confirmation|unsubscribe|magic|activate|activation|password)(?:[-_]|$)",
    re.IGNORECASE,
)
# "step-2", "powerloom-v2": words, not a code.
_SLUG = re.compile(r"[a-z]+(?:[-_](?:[a-z]+|v?[0-9]{1,4}))*")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
_PREFIXED_ID = re.compile(r"(?:prj_|org_|usr_|mon_|evt_|job_)[a-z0-9_-]{10,}", re.IGNORECASE)
_WORD = re.compile(r"[A-Za-z0-9_-]+")
_LETTERS = re.compile(r"[A-Za-z]+")
_DIGIT = re.compile(r"[0-9]")
_CASE_CHANGE = re.compile(r"[a-z][A-Z]")
_SIGNED_PATH = re.compile(r'"@(?:path|target-uri|request-target)"')


def _is_random(value: str) -> bool:
    if _SLUG.fullmatch(value) or _PUBLIC_ADDRESS.fullmatch(value):
        return False
    return len(value) >= 16 or (len(value) >= 6 and _DIGIT.search(value) is not None)


def _is_id(segment: str) -> bool:
    if _UUID.fullmatch(segment) or _PREFIXED_ID.fullmatch(segment):
        return True
    if len(segment) >= 18 and _WORD.fullmatch(segment) and _DIGIT.search(segment):
        return True
    # Random letters without a digit.
    return (
        len(segment) >= 16
        and _LETTERS.fullmatch(segment) is not None
        and len(_CASE_CHANGE.findall(segment)) >= 3
    )


def _mask_segment(parent: str | None, segment: str) -> str:
    if len(segment) < 6:
        return segment
    value = unquote(segment)
    if _JWT.fullmatch(value) or _EMAIL.fullmatch(value):
        return REDACTED
    if parent is not None and _SECRET_PARENT.search(parent) and _is_random(value):
        return REDACTED
    return ":id" if _is_id(segment) else segment


def mask_path(path: str) -> str:
    segments = path.split("/")
    parents = [None, *segments]
    return "/".join(_mask_segment(p, s) for p, s in zip(parents, segments))


def signs_path(signature_input: str) -> bool:
    """A signature over the path can only be checked against the real one."""
    return _SIGNED_PATH.search(signature_input) is not None
