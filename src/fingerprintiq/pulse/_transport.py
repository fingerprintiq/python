"""Pulse event transport: one background thread does all the work."""

from __future__ import annotations

import atexit
import math
import os
import sys
import threading
import time
from collections import deque
from typing import Any

import httpx

from fingerprintiq._http import DEFAULT_ENDPOINT, build_sync_client, error_text
from fingerprintiq.pulse._fingerprint import collect_machine_fingerprint

IDENTIFY_PATH = "/v1/pulse/identify"
EVENT_PATH = "/v1/pulse/event"

DEFAULT_FLUSH_INTERVAL = 30.0
DEFAULT_MAX_BATCH_SIZE = 25
REQUEST_TIMEOUT = 1.0
SHUTDOWN_TIMEOUT = 2.0
# How many events wait while we cannot send them. Our API reads no more in one request.
MAX_WAITING = 500


def debug(message: str) -> None:
    """For the people who build the CLI. Its users did not choose us, so they see nothing."""
    if os.environ.get("FINGERPRINTIQ_DEBUG", "").strip().lower() in ("1", "true", "yes"):
        print(f"[fingerprintiq] {message}", file=sys.stderr)


class PulseTransport:
    """Keeps events and sends them from a background thread.

    Only `shutdown()` makes the tool wait, because that thread ends with the process.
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
    ) -> None:
        self._tool = tool
        self._version = version
        self._endpoint = endpoint
        self._flush_interval = flush_interval
        self._max_batch_size = max(1, min(max_batch_size, MAX_WAITING))

        # Not in the thread, because it loads modules. When a tool forks during an import,
        # its child has half a module, and cannot use it either.
        self._client = build_sync_client(api_key, endpoint=endpoint, timeout=REQUEST_TIMEOUT)

        # Re-entrant, because a signal handler may call track() in the middle of track().
        self._lock = threading.RLock()
        # When it is full, the oldest events make room.
        self._waiting: deque[dict[str, Any]] = deque(maxlen=MAX_WAITING)
        self._thread: threading.Thread | None = None
        self._wake = threading.Event()
        self._stopped_at: float | None = None

        # Written by the thread only.
        self._machine: dict[str, object] | None = None
        self._machine_id: str | None = None
        self._asked_at = math.inf

        # Not at the first event: a tool may call track() at exit, and exit handlers run
        # in reverse order.
        atexit.register(self.shutdown)
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._stop_in_child)

    def _stop_in_child(self) -> None:
        """A forked child has no thread, and a lock that was held stays locked in it for ever."""
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._thread = None
        self._stopped_at = 0.0

    def enqueue(self, event: dict[str, Any]) -> None:
        with self._lock:
            if self._stopped_at is not None:
                return
            self._waiting.append(event)
            if self._thread is None:
                self._start()
        self._wake_when_full()

    def flush(self) -> None:
        self._wake.set()

    def shutdown(self) -> None:
        """Send what is waiting, and give up when we do not answer."""
        with self._lock:
            if self._stopped_at is None:
                self._stopped_at = time.monotonic()
            stopped_at, thread = self._stopped_at, self._thread
        self._wake.set()

        while thread is not None and thread.is_alive():
            # httpx limits each phase of a request, but not their sum, and a DNS lookup
            # not at all. So we count here too, and leave the thread behind.
            request_ends = max(stopped_at, self._asked_at) + REQUEST_TIMEOUT * 1.25
            if time.monotonic() > min(request_ends, stopped_at + SHUTDOWN_TIMEOUT):
                debug("Pulse got no answer in time.")
                # The next call, such as the one at exit, has nothing to wait for.
                self._thread = None
                return
            thread.join(0.05)

    def _start(self) -> None:
        thread = threading.Thread(target=self._run, daemon=True, name="fingerprintiq-pulse")
        try:
            thread.start()
        except RuntimeError as exc:  # The system has no thread left, or Python is ending.
            debug(f"Pulse could not start. {exc}")
            return
        self._thread = thread

    def _wake_when_full(self) -> None:
        """Without a machine ID a full batch waits, or each event would ask for one again."""
        if self._machine_id is not None and len(self._waiting) >= self._max_batch_size:
            self._wake.set()

    def _run(self) -> None:
        try:
            with self._client:
                self._identify()
                self._wake_when_full()
                # When we did not answer during shutdown(), nobody waits for a second try.
                while self._machine_id is not None or self._stopped_at is None:
                    self._wake.wait(self._flush_interval)
                    self._wake.clear()
                    is_last = self._stopped_at is not None
                    self._send_waiting()
                    if is_last:
                        return
        except Exception as exc:
            debug(f"Pulse stopped. {exc}")

    def _send_waiting(self) -> None:
        # Our API refuses events of a machine it does not know. They wait for the next flush.
        if not self._waiting or (self._machine_id is None and not self._identify()):
            return
        while self._waiting:
            with self._lock:
                size = min(len(self._waiting), self._max_batch_size)
                batch = [self._waiting.popleft() for _ in range(size)]
            payload = {
                "machineId": self._machine_id,
                "tool": self._tool,
                "toolVersion": self._version,
                "events": batch,
            }
            # A batch that fails is dropped. Our API may have saved it, and would count it twice.
            if self._post(EVENT_PATH, payload) is None:
                return
            events = "event" if size == 1 else "events"
            debug(f"Pulse sent {size} {events} for {self._tool} {self._version}.")

    def _identify(self) -> bool:
        if self._machine is None:
            self._machine = collect_machine_fingerprint().to_api()
        response = self._post(IDENTIFY_PATH, self._machine)
        if response is None:
            return False
        try:
            self._machine_id = response.json()["machineId"]
        except (ValueError, KeyError, TypeError):
            debug(f"Pulse could not read the answer of {self._endpoint}.")
        return self._machine_id is not None

    def _post(self, path: str, body: dict[str, Any]) -> httpx.Response | None:
        """The answer, or None when it failed. Analytics must never break the CLI."""
        self._asked_at = time.monotonic()
        try:
            response = self._client.post(path, json=body)
        except httpx.TimeoutException:
            debug("Pulse got no answer in time.")
        except Exception as exc:
            debug(f"Pulse could not reach {self._endpoint}. {exc}")
        else:
            if response.is_success:
                return response
            debug(f"Pulse API error: {response.status_code}. {error_text(response)}")
        return None
