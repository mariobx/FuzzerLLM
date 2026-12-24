"""M8 Wave 1b: O(1)-RAM event bus + 4-zone path helpers.

The :class:`PipelineEventBus` keeps only the active target's events in RAM
and resets them between targets, so memory stays bounded regardless of how
many targets a run processes. Compact per-target tab summaries and filtered
target entries are retained as small dicts instead of full event objects.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class PipelineEvent(BaseModel):
    """A single pipeline lifecycle event."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    event_type: str
    target_id: str = ""
    slug: str = ""
    stage: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)


class PipelineEventBus:
    """Thread-safe event bus with bounded RAM usage.

    Only the active target's events are held in RAM; switching targets via
    :meth:`begin_target` clears the previous list in O(1) time. Compact
    summaries for completed targets are kept in lightweight dicts.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_events: list[PipelineEvent] = []
        self._active_target_id: str = ""
        self._active_slug: str = ""
        self._events_jsonl_path: Path | None = None
        self._tab_summaries: list[dict[str, Any]] = []
        self._filtered_targets: list[dict[str, Any]] = []
        self._callbacks: list[Callable[[PipelineEvent], None]] = []
        self._queues: list[tuple[asyncio.Queue, asyncio.AbstractEventLoop | None]] = []

    # ------------------------------------------------------------------ #
    # Subscription management
    # ------------------------------------------------------------------ #

    def subscribe(self, cb: Callable[[PipelineEvent], None]) -> None:
        """Register a synchronous callback invoked on every event."""
        with self._lock:
            self._callbacks.append(cb)

    def unsubscribe(self, cb: Callable[[PipelineEvent], None]) -> None:
        """Remove a previously registered callback."""
        with self._lock:
            self._callbacks = [c for c in self._callbacks if c is not cb]

    def subscribe_queue(
        self, q: asyncio.Queue, loop: asyncio.AbstractEventLoop | None = None
    ) -> None:
        """Register an ``asyncio.Queue`` subscriber.

        When *loop* is provided the bus delivers via
        ``loop.call_soon_threadsafe`` so producers on other threads are safe.
        """
        with self._lock:
            self._queues.append((q, loop))

    def unsubscribe_queue(self, q: asyncio.Queue) -> None:
        """Remove a previously registered queue subscriber."""
        with self._lock:
            self._queues = [(eq, lp) for (eq, lp) in self._queues if eq is not q]

    # ------------------------------------------------------------------ #
    # Target lifecycle
    # ------------------------------------------------------------------ #

    def begin_target(
        self,
        target_id: str,
        slug: str,
        events_jsonl_path: Path | None = None,
    ) -> None:
        """Start tracking a new target, resetting active events in O(1) RAM."""
        with self._lock:
            self._active_events = []  # O(1) RAM reset between targets
            self._active_target_id = target_id
            self._active_slug = slug
            self._events_jsonl_path = events_jsonl_path

    # ------------------------------------------------------------------ #
    # Emission
    # ------------------------------------------------------------------ #

    def emit(
        self,
        event_type: str,
        *,
        target_id: str = "",
        slug: str = "",
        stage: str = "",
        payload: dict[str, Any] | None = None,
        events_jsonl_path: Path | None = None,
    ) -> PipelineEvent:
        """Build, store, persist and broadcast a single event."""
        event = PipelineEvent(
            event_type=event_type,
            target_id=target_id,
            slug=slug,
            stage=stage,
            payload=payload if payload is not None else {},
        )
        with self._lock:
            self._active_events.append(event)
            jsonl_path = events_jsonl_path or self._events_jsonl_path
            self._append_jsonl(event, jsonl_path)
            callbacks = list(self._callbacks)
            queues = list(self._queues)

        self._notify(callbacks, event)
        self._notify_queues(queues, event)
        return event

    def _append_jsonl(self, event: PipelineEvent, path: Path | None) -> None:
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            line = event.model_dump_json() + "\n"
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError as exc:
            logger.debug("Failed to append event JSONL to %s: %s", path, exc)

    def _notify(
        self, callbacks: list[Callable[[PipelineEvent], None]], event: PipelineEvent
    ) -> None:
        for cb in callbacks:
            try:
                cb(event)
            except Exception as exc:  # noqa: BLE001 - subscriber isolation
                logger.debug("Event callback %r failed: %s", cb, exc)

    def _notify_queues(
        self,
        queues: list[tuple[asyncio.Queue, asyncio.AbstractEventLoop | None]],
        event: PipelineEvent,
    ) -> None:
        for q, loop in queues:
            try:
                if loop is not None:
                    loop.call_soon_threadsafe(self._safe_put, q, event)
                else:
                    self._safe_put(q, event)
            except RuntimeError as exc:
                logger.debug("Event loop for queue unavailable: %s", exc)

    @staticmethod
    def _safe_put(q: asyncio.Queue, event: PipelineEvent) -> None:
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            logger.debug("Event queue full, dropping event %s", event.event_type)

    # ------------------------------------------------------------------ #
    # Compact per-target records
    # ------------------------------------------------------------------ #

    def record_tab_summary(self, summary: dict[str, Any]) -> None:
        """Append or update a compact summary keyed by ``target_id``."""
        target_id = summary.get("target_id", "")
        with self._lock:
            for i, existing in enumerate(self._tab_summaries):
                if existing.get("target_id") == target_id:
                    self._tab_summaries[i] = summary
                    return
            self._tab_summaries.append(summary)

    def record_filtered_target(self, entry: dict[str, Any]) -> None:
        """Record a filtered/skipped target entry."""
        with self._lock:
            self._filtered_targets.append(entry)

    # ------------------------------------------------------------------ #
    # Accessors
    # ------------------------------------------------------------------ #

    def get_active_events(self) -> list[PipelineEvent]:
        with self._lock:
            return list(self._active_events)

    def get_tab_summaries(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._tab_summaries)

    def get_filtered_targets(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._filtered_targets)

    def reset(self) -> None:
        """Clear all in-RAM state (active events, summaries, filtered targets)."""
        with self._lock:
            self._active_events = []
            self._active_target_id = ""
            self._active_slug = ""
            self._events_jsonl_path = None
            self._tab_summaries = []
            self._filtered_targets = []


# ---------------------------------------------------------------------- #
# 4-zone path resolver helpers
# ---------------------------------------------------------------------- #


def resolve_target_dir_from_trajectory(trajectory_path: Path) -> Path:
    """Resolve the target directory from a trajectory file path.

    If the trajectory lives under a ``metadata`` directory, return its
    grandparent (the target dir); otherwise return the parent.
    """
    parent = trajectory_path.parent
    if parent.name == "metadata":
        return parent.parent
    return parent


def find_trajectory(target_dir: Path) -> Path | None:
    """Return the first ``*_trajectory.json`` inside ``target_dir/metadata``."""
    metadata_dir = target_dir / "metadata"
    if not metadata_dir.is_dir():
        return None
    candidates = sorted(metadata_dir.glob("*_trajectory.json"))
    if candidates:
        return candidates[0]
    return None


def find_events_jsonl(target_dir: Path) -> Path | None:
    """Return ``target_dir/metadata/events.jsonl`` if it exists."""
    path = target_dir / "metadata" / "events.jsonl"
    return path if path.exists() else None


def find_harness_py(target_dir: Path) -> Path | None:
    """Return ``target_dir/harness/atheris_harness.py`` if it exists."""
    path = target_dir / "harness" / "atheris_harness.py"
    return path if path.exists() else None


def find_triage_report(target_dir: Path) -> Path | None:
    """Return ``target_dir/crashes/triage_report.json`` if it exists."""
    path = target_dir / "crashes" / "triage_report.json"
    return path if path.exists() else None


# ---------------------------------------------------------------------- #
# Module singleton
# ---------------------------------------------------------------------- #

GLOBAL_EVENT_BUS = PipelineEventBus()