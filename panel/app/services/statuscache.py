"""Background-refreshed cache for expensive status aggregations.

The dashboard shells out to docker/systemctl/DNS/openssl per service, which
adds up to several seconds per page load. Readers should never wait for
that: a daemon thread refreshes each registered producer on an interval and
readers always get the freshest completed snapshot instantly.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable

_lock = threading.Lock()
_entries: dict[str, dict[str, Any]] = {}
_wake = threading.Event()
_started = False


def register(name: str, producer: Callable[[], Any], interval: float) -> None:
    with _lock:
        _entries[name] = {
            "producer": producer,
            "interval": interval,
            "value": None,
            "ready": False,
            "stamp": 0.0,
        }
    _wake.set()
    _ensure_loop()


def get(name: str) -> Any:
    """Latest snapshot. Computes synchronously only if the background loop
    has not produced a value yet (first seconds after panel boot)."""
    with _lock:
        entry = _entries.get(name)
        if entry is None:
            raise KeyError(name)
        if entry["ready"]:
            return entry["value"]
        producer = entry["producer"]
    value = producer()
    with _lock:
        entry["value"] = value
        entry["ready"] = True
        entry["stamp"] = time.monotonic()
    return value


def invalidate(name: str) -> None:
    """Schedule an immediate background refresh (e.g. after the user starts
    or stops a service). Keeps serving the previous snapshot until the fresh
    one lands, so readers never block."""
    with _lock:
        entry = _entries.get(name)
        if entry is not None:
            entry["stamp"] = 0.0
    _wake.set()


def _loop() -> None:
    while True:
        work: list[tuple[str, Callable[[], Any]]] = []
        with _lock:
            now = time.monotonic()
            for name, entry in _entries.items():
                if now - entry["stamp"] >= entry["interval"]:
                    entry["stamp"] = now
                    work.append((name, entry["producer"]))
        for name, producer in work:
            try:
                value = producer()
            except Exception:  # noqa: BLE001 — a failing probe must not kill the loop
                continue
            with _lock:
                entry = _entries.get(name)
                if entry is not None:
                    entry["value"] = value
                    entry["ready"] = True
        _wake.wait(5.0)
        _wake.clear()


def _ensure_loop() -> None:
    global _started
    with _lock:
        if _started:
            return
        _started = True
    threading.Thread(target=_loop, daemon=True).start()
