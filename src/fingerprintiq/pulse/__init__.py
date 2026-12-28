"""Pulse — CLI usage analytics and machine fingerprinting."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from typing import Any

from fingerprintiq._http import DEFAULT_ENDPOINT
from fingerprintiq.pulse._fingerprint import (
    MachineFingerprint,
    collect_machine_fingerprint,
)
from fingerprintiq.pulse._transport import (
    DEFAULT_FLUSH_INTERVAL,
    DEFAULT_MAX_BATCH_SIZE,
    PulseTransport,
    debug,
)

_OPT_OUT_VALUES = frozenset({"1", "true", "yes"})
_OPT_OUT_ENV_VARS = ("DO_NOT_TRACK", "FINGERPRINTIQ_OPTOUT")


def _is_opted_out() -> bool:
    for name in _OPT_OUT_ENV_VARS:
        value = os.environ.get(name, "").strip().lower()
        if value in _OPT_OUT_VALUES:
            return True
    return False


class Pulse:
    """Track CLI usage and machine fingerprint events.

    Instantiate once at startup with the tool name and version, then call
    `pulse.track(command)` for each invocation you want to record. A background
    thread reads the machine and sends the commands, so your tool never waits
    for us, except in `shutdown()`: 2 seconds at most, and that only when we do
    not answer.

    When we cannot be reached, the last 500 commands wait for the next try.

    Honors `DO_NOT_TRACK=1` and `FINGERPRINTIQ_OPTOUT=1` (and `=true`) by
    default. Set `respect_opt_out=False` to disable this check.
    """

    def __init__(
        self,
        *,
        api_key: str,
        tool: str,
        version: str,
        endpoint: str = DEFAULT_ENDPOINT,
        flush_interval: float = DEFAULT_FLUSH_INTERVAL,
        max_batch_size: int = DEFAULT_MAX_BATCH_SIZE,
        respect_opt_out: bool = True,
    ) -> None:
        self._transport: PulseTransport | None = None
        if respect_opt_out and _is_opted_out():
            return
        try:
            self._transport = PulseTransport(
                api_key=api_key,
                tool=tool,
                version=version,
                endpoint=endpoint,
                flush_interval=flush_interval,
                max_batch_size=max_batch_size,
            )
        except Exception as exc:  # Such as a SOCKS proxy that httpx has no package for.
            debug(f"Pulse could not start. {exc}")

    def track(
        self,
        command: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Put a command in the queue. The first one also starts the background thread."""
        if self._transport is None:
            return
        event: dict[str, Any] = {
            "command": command,
            "timestamp": int(time.time() * 1000),
        }
        if metadata:
            duration = metadata.get("duration_ms")
            if isinstance(duration, (int, float)):
                event["durationMs"] = duration
            success = metadata.get("success")
            if isinstance(success, bool):
                event["success"] = success
            event["metadata"] = dict(metadata)
        self._transport.enqueue(event)

    def flush(self) -> None:
        """Send what is waiting now, in the background, instead of within 30 seconds."""
        if self._transport is not None:
            self._transport.flush()

    def shutdown(self) -> None:
        """Send what is waiting before your tool ends. Python calls this at exit too.

        Later commands are not recorded.
        """
        if self._transport is not None:
            self._transport.shutdown()


__all__ = [
    "MachineFingerprint",
    "Pulse",
    "collect_machine_fingerprint",
]
