"""The decision about one visit, shared by the sync and the async client."""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable, Literal
from urllib.parse import quote

import httpx

from fingerprintiq._http import raise_for_status

DEFAULT_MAX_AGE = 300.0
DEFAULT_VISIT_TIMEOUT = 2.0
TRIES = 3
PAUSE = 0.4

Problem = Literal["missing", "unknown", "used", "too_old", "unavailable"]
OnError = Callable[[Exception], None]

_log = logging.getLogger("fingerprintiq")


@dataclass
class VisitCheck:
    """What to do with a visit.

    `visit` is the answer of https://docs.fingerprintiq.com/api/events, and None
    when there is a `problem`. `is_blocked`: one of your rules says block, or it
    is a bot, also when the visit was used before or is too old. `needs_proof`: a
    rule says challenge, or there is a `problem`, so ask for a confirmed email, a
    code or the like. `problem` says why there is no visit: the page sent no ID,
    we do not know the ID, it was used before, it is too old, or we could not be
    asked.
    """

    visit: Mapping[str, Any] | None
    is_blocked: bool
    needs_proof: bool
    problem: Problem | None = None


def without(problem: Problem, is_blocked: bool = False) -> VisitCheck:
    return VisitCheck(visit=None, is_blocked=is_blocked, needs_proof=True, problem=problem)


def no_visit(request_id: object) -> VisitCheck | None:
    """The answer for something that can't be one of our IDs, without asking, so
    nobody can send one that looks like an outage of ours."""
    if not isinstance(request_id, str) or not request_id:
        return without("missing")
    return None if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", request_id) else without("unknown")


def use_request(request_id: str, use: str) -> tuple[str, dict[str, str]]:
    """Path and body. `by` is the same for every try, so that a try whose answer
    got lost does not count as the first use."""
    return f"/v1/events/{quote(request_id, safe='')}/use", {"use": use, "by": str(uuid.uuid4())}


def decide(response: httpx.Response, *, max_age: float, is_last_try: bool) -> VisitCheck | None:
    """The decision, or None to try again. Raises when we could not be asked."""
    status = response.status_code
    if status == 409:
        try:
            told = dict(response.json())
        except (ValueError, TypeError):
            told = {}
        problem: Problem = "too_old" if told.get("problem") == "too_old" else "used"
        return without(problem, told.get("isBlocked") is True)
    # The visit is saved just after the page got its answer.
    if status in (404, 429) or status >= 500:
        if not is_last_try:
            return None
        if status == 404:
            return without("unknown")
    raise_for_status(response)

    visit = response.json()
    action = (visit.get("decision") or {}).get("action")
    is_blocked = action == "block" or visit["verdicts"]["bot"]["result"]
    if time.time() - visit["timestamp"] / 1000 > max_age:
        return without("too_old", is_blocked)
    return VisitCheck(
        visit=visit,
        is_blocked=is_blocked,
        needs_proof=action == "challenge",
    )


def unavailable(error: Exception, on_error: OnError | None) -> VisitCheck:
    if on_error is not None:
        on_error(error)
    else:
        _log.error("FingerprintIQ could not check a visit: %s", error or repr(error))
    return without("unavailable")
