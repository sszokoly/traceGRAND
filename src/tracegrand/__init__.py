"""Grandstream event library and formatting helpers for Python consumers."""

from ._version import __version__
from .events import FXSEvent, SIPEvent


def format_event(event: FXSEvent | SIPEvent) -> str:
    """Return one stable, human-readable line for a built-in event."""
    if isinstance(event, FXSEvent):
        return (
            f"{event.ts.isoformat()} {event.dir.upper()} "
            f"{event.src} -> {event.dst} {event.label}: {event.descr}"
        )
    if isinstance(event, SIPEvent):
        source, destination = (
            (event.src, "ATA") if event.dir == "in" else ("ATA", event.dst)
        )
        return (
            f"{event.ts.isoformat()} {event.dir.upper()} "
            f"{source} -> {destination}: {event.descr}"
        )
    raise TypeError(f"unsupported event type: {type(event).__name__}")
