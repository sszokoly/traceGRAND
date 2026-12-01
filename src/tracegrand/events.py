"""Renderer-independent models specific to each ladder event group."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol, runtime_checkable


@dataclass(frozen=True, slots=True)
class FXSEvent:
    """An immutable FXS ladder event with a caller-provided datetime ts."""

    dir: Literal["in", "out"]
    label: str
    src: str
    dst: str
    descr: str
    ts: datetime


@dataclass(frozen=True, slots=True)
class SIPEvent:
    """An immutable SIP event with a full wire message and readable description."""

    dir: Literal["in", "out"]
    src: str
    src_port: int
    dst: str
    dst_port: int
    proto: Literal["UDP", "TCP", "TLS"]
    body: str
    descr: str
    ts: datetime


@runtime_checkable
class TraceEvent(Protocol):
    """Minimal common contract for values yielded by the mixed event iterator."""

    @property
    def ts(self) -> datetime:
        """Return the event timestamp."""
        ...
