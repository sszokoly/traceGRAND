"""Display-only call identity and event color policy; no parser or UI state."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, TypeAlias

from ..events import FXSEvent, SIPEvent


SIP_PALETTE_SIZE = 8
ColorRole: TypeAlias = int | Literal["sip-unknown", "analog-in", "analog-out"]
SIP_COLOR_NAMES = ("Blue", "Rose", "Green", "Lavender", "Cyan", "Mauve", "Teal", "Red")


@dataclass(frozen=True, slots=True)
class EventPalette:
    """Theme-specific colors for stable, theme-independent logical roles."""

    sip: tuple[str, ...]
    analog_in: str
    analog_out: str
    neutral: str

    def color_for(self, role: ColorRole) -> str:
        if isinstance(role, int):
            return self.sip[role]
        if role == "analog-in":
            return self.analog_in
        if role == "analog-out":
            return self.analog_out
        return self.neutral


# Medium-saturation semantic slots; both variants preserve the same hue order.
# Orange/yellow are reserved for analog direction and never enter SIP rotation.
DARK_PALETTE = EventPalette(
    ("#82aaff", "#e99ac0", "#8cc9a0", "#b8a0df", "#7dc7dc", "#d49ada", "#7dc9b5", "#ef9a9a"),
    analog_in="#ffa62b",
    analog_out="#e2cf75",
    neutral="#bdbdbd",
)
LIGHT_PALETTE = EventPalette(
    ("#2859a6", "#953c68", "#28613e", "#684791", "#245e6c", "#7c4082", "#235f50", "#983b47"),
    analog_in="#844512",
    analog_out="#6b5600",
    neutral="#515151",
)


def palette_for(*, dark: bool) -> EventPalette:
    """Resolve physical colors without modifying any stored call assignments."""
    return DARK_PALETTE if dark else LIGHT_PALETTE


def extract_call_id(wire: str) -> str | None:
    """Read one unambiguous Call-ID from canonical SIP headers, never payload.

    Full and compact header names are case-insensitive. Values remain opaque
    and case-sensitive after surrounding whitespace is removed. Missing, empty,
    or conflicting values have no usable identity; this does not reject events.
    """
    header = wire.partition("\r\n\r\n")[0]
    values: set[str] = set()
    for line in header.split("\r\n")[1:]:
        name, separator, value = line.partition(":")
        if separator and name.strip().lower() in ("call-id", "i"):
            value = value.strip()
            if not value:
                return None
            values.add(value)
    return next(iter(values)) if len(values) == 1 else None


class CallColorRegistry:
    """Keep first-seen Call-ID palette slots until display Clear.

    Assignments are independent of retained rows, message direction, and theme.
    Only ID/index pairs survive eviction; old events are not retained here.
    """

    def __init__(self) -> None:
        self.assignments: dict[str, int] = {}
        self.next_assignment = 0

    def index_for(self, call_id: str) -> int:
        """Return the stored slot, allocating once for a new usable identifier."""
        if call_id not in self.assignments:
            self.assignments[call_id] = self.next_assignment % SIP_PALETTE_SIZE
            self.next_assignment += 1
        return self.assignments[call_id]

    def role_for(self, event: FXSEvent | SIPEvent) -> ColorRole:
        """Classify one arriving event without changing it or rejecting it."""
        if isinstance(event, FXSEvent):
            return "analog-in" if event.dir == "in" else "analog-out"
        call_id = extract_call_id(event.body)
        return "sip-unknown" if call_id is None else self.index_for(call_id)

    def clear(self) -> None:
        """Start allocation at slot zero for the next displayed visual trace."""
        self.assignments.clear()
        self.next_assignment = 0
