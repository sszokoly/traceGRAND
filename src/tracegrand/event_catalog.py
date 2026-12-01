"""Immutable metadata for implemented event types; discovery never runs parsers.

Registration order is parser routing precedence. Display order is independent.
Selections resolve to factories, not shared parser instances or global defaults.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from .event_modules import EventModuleFactory
from .events import FXSEvent, SIPEvent, TraceEvent
from .fxs_module import FXSModule
from .sip_module import SIPModule


@dataclass(frozen=True, slots=True)
class EventRegistration:
    key: str
    event_type: type[TraceEvent]
    factory: EventModuleFactory
    display_order: int

    @property
    def name(self) -> str:
        return self.event_type.__name__


@dataclass(frozen=True, slots=True)
class EventCatalog:
    """A fixed set of implemented families, in deterministic routing order."""

    registrations: tuple[EventRegistration, ...]

    def __post_init__(self) -> None:
        if any(not item.key for item in self.registrations):
            raise ValueError("event registration keys must not be empty")
        if len(self.keys) != len(self.registrations):
            raise ValueError("event registration keys must be unique")

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(item.key for item in self.registrations)

    @property
    def display(self) -> tuple[EventRegistration, ...]:
        return tuple(sorted(self.registrations, key=lambda item: item.display_order))

    @property
    def factories(self) -> tuple[EventModuleFactory, ...]:
        return tuple(item.factory for item in self.registrations)

    def resolve(self, keys: Iterable[str]) -> tuple[EventModuleFactory, ...]:
        """Validate a UI confirmation and freeze its ordered parser factories."""
        selected = frozenset(keys)
        if not selected or not selected <= self.keys:
            raise ValueError("select at least one registered event type")
        return tuple(item.factory for item in self.registrations if item.key in selected)


EVENT_CATALOG = EventCatalog((
    EventRegistration("fxs", FXSEvent, FXSModule, display_order=1),
    EventRegistration("sip", SIPEvent, SIPModule, display_order=0),
))
