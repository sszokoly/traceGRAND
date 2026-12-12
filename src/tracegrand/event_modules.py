"""Contracts for project-local modules in the mixed syslog event pipeline."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, TypeAlias, runtime_checkable

from .events import TraceEvent


@dataclass(frozen=True, slots=True)
class CaptureHeader:
    """Metadata retained from a supported Grandstream capture header.

    ``escaped_newline`` marks a removed collector-export record terminator;
    ordinary capture headers keep the backward-compatible false default.
    """

    sender: str
    severity: str
    device: str
    device_id: str
    firmware: str
    tag: str
    rfc3164_ts: datetime | None = None
    collector_ts: datetime | None = None
    escaped_newline: bool = False


HeaderObserver: TypeAlias = Callable[[CaptureHeader], None]


@dataclass(frozen=True, slots=True)
class CaptureFragment:
    """One complete physical line normalized for event-module routing."""

    sequence: int
    payload: str
    header: CaptureHeader | None
    ts: datetime | None


@dataclass(frozen=True, slots=True)
class CollectorResult:
    """The action an active multiline collector requests from the router."""

    event: TraceEvent | None
    active: bool
    replay: bool
    passthrough: bool = False

    def __post_init__(self) -> None:
        if self.active and (self.event is not None or self.replay):
            raise ValueError("An active collector cannot emit or replay")
        if self.passthrough and not self.active:
            raise ValueError("Passthrough must retain an active collector")

    @classmethod
    def keep(cls) -> CollectorResult:
        """Keep collecting after consuming the current fragment."""
        return cls(event=None, active=True, replay=False)

    @classmethod
    def bypass(cls) -> CollectorResult:
        """Keep collecting while other modules evaluate this unrelated fragment."""
        return cls(event=None, active=True, replay=False, passthrough=True)

    @classmethod
    def emit(cls, event: TraceEvent, *, replay: bool = False) -> CollectorResult:
        """Finish with an event, optionally returning the fragment to idle routing."""
        return cls(event=event, active=False, replay=replay)

    @classmethod
    def abandon(cls, *, replay: bool = False) -> CollectorResult:
        """Finish without an event, optionally returning the fragment to routing."""
        return cls(event=None, active=False, replay=replay)


@runtime_checkable
class ActiveCollector(Protocol):
    """Own fragments after a start, optionally passing unrelated records through."""

    def feed(self, fragment: CaptureFragment) -> CollectorResult:
        """Consume, bypass while active, or finish and optionally replay a fragment."""
        ...

    def finish(self) -> TraceEvent | None:
        """Return an EOF-finalized event, if the module can safely emit one."""
        ...


IdleResult: TypeAlias = TraceEvent | ActiveCollector | None


@runtime_checkable
class EventModule(Protocol):
    """Examine idle fragments or records explicitly bypassed by another module."""

    def accept(self, fragment: CaptureFragment) -> IdleResult:
        """Ignore, emit immediately, or claim a multiline event."""
        ...


EventModuleFactory: TypeAlias = Callable[[], EventModule]
