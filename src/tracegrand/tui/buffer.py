"""Authoritative first-in event ownership, independent of the visible ladder.

Admission happens before presentation/matching queues or topology changes.
Only Clear releases capacity. Entry identities are never event equality or
timestamps: even identical emissions occupy distinct sequence positions.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TypeAlias

from rich.cells import cell_len

from ..events import FXSEvent, SIPEvent
from .colors import CallColorRegistry, ColorRole
from .filtering import SIPFields, inspect_sip


LadderEvent: TypeAlias = FXSEvent | SIPEvent
EntryKey: TypeAlias = tuple[int, int]


@dataclass(frozen=True, slots=True)
class RetainedEntry:
    key: EntryKey
    event: LadderEvent
    role: ColorRole
    width: int
    sip: SIPFields | None


class EventBuffer:
    def __init__(self, capacity: int, registry: CallColorRegistry | None = None) -> None:
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise ValueError("max_events must be a positive integer")
        self.capacity = capacity
        self.registry = registry if registry is not None else CallColorRegistry()
        self.epoch = 0
        self._entries: list[RetainedEntry] = []

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def full(self) -> bool:
        return len(self) == self.capacity

    @property
    def entries(self) -> tuple[RetainedEntry, ...]:
        return tuple(self._entries)

    def slice(self, start: int, stop: int | None = None) -> tuple[RetainedEntry, ...]:
        return tuple(self._entries[start:stop])

    def admit(self, event: LadderEvent) -> RetainedEntry | None:
        if self.full:
            return None
        entry = RetainedEntry(
            (self.epoch, len(self)), event, self.registry.role_for(event),
            cell_len("".join(char if char.isprintable() else " " for char in event.descr)),
            inspect_sip(event.body) if isinstance(event, SIPEvent) else None,
        )
        self._entries.append(entry)
        return entry

    def admit_many(self, events: Iterable[LadderEvent]) -> tuple[RetainedEntry, ...]:
        admitted: list[RetainedEntry] = []
        for event in events:
            if entry := self.admit(event):
                admitted.append(entry)
        return tuple(admitted)

    def clear(self) -> None:
        self.epoch += 1
        self._entries.clear()
        self.registry.clear()
