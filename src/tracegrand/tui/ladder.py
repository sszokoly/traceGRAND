"""Virtualized, renderer-only SIP and analog event ladder."""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import re
from typing import TypeAlias

from rich.cells import cell_len
from rich.console import Console
from rich.style import Style
from rich.text import Text
from textual import events
from textual.binding import Binding
from textual.geometry import Region, Size
from textual.message import Message
from textual.scrollbar import ScrollDown, ScrollTo, ScrollUp
from textual.scroll_view import ScrollView
from textual.strip import Strip
from textual.widget import Widget

from ..ata import PortStatusSnapshot
from ..events import FXSEvent, SIPEvent
from .colors import CallColorRegistry, ColorRole, palette_for
from .buffer import EntryKey, EventBuffer, RetainedEntry
from .viewport import HorizontalViewport, PaneGeometry


LadderEvent: TypeAlias = FXSEvent | SIPEvent
TIME_WIDTH = 13
LANE_WIDTH = 12
MAX_EVENTS = 10_000

# Port order is the device's zero-based analog port order, not the SIP account.
_PORT_LAYOUTS: dict[str, tuple[str, ...]] = {
    "HT801": ("FXS1",),
    "HT802": ("FXS1", "FXS2"),
    "HT812": ("FXS1", "FXS2"),
    "HT814": tuple(f"FXS{number}" for number in range(1, 5)),
    "HT818": tuple(f"FXS{number}" for number in range(1, 9)),
    "HT503": ("FXS1", "FXO1"),
    "HT813": ("FXS1", "FXO1"),
}


def port_labels(snapshot: PortStatusSnapshot) -> dict[str, str]:
    """Map stable parser port IDs to known hardware labels; never guess a type."""
    model = re.sub(r"[\s_-]", "", (snapshot.model or "").upper())
    model = model.removeprefix("GRANDSTREAM").removesuffix("V2")
    return {
        f"PORT{index}": label
        for index, label in enumerate(_PORT_LAYOUTS.get(model, ()), start=1)
    }


def clock(event: LadderEvent) -> str:
    """Format display time without changing the stored timestamp."""
    return event.ts.strftime("%H:%M:%S.") + f"{event.ts.microsecond // 1000:03d}"


def single_line(value: str) -> str:
    """Keep firmware text literal, single-line, and free of terminal controls."""
    return "".join(character if character.isprintable() else " " for character in value)


def sip_label(event: SIPEvent) -> str:
    """Return the request method or response status code, not its summary text."""
    first_line = event.body.splitlines()[0] if event.body else ""
    parts = first_line.split()
    if not parts:
        return "SIP"
    if parts[0].upper() == "SIP/2.0":
        return parts[1] if len(parts) > 1 else "SIP"
    return parts[0].upper()


@dataclass(frozen=True)
class Entity:
    key: str
    label: str
    kind: str
    width: int


class LadderModel:
    """Own admitted topology and a separately replaceable visible projection."""

    def __init__(
        self,
        *,
        peers: tuple[str, ...] = (),
        primary: str | None = None,
        failover: str | None = None,
        ports: dict[str, str] | None = None,
        max_events: int | None = None,
    ) -> None:
        self.primary = primary
        self.failover = failover
        self.peers = list(dict.fromkeys(peer for peer in (primary, failover, *peers) if peer))
        self.ports = dict(ports or {})
        self.events: list[LadderEvent] = []
        self.color_registry = CallColorRegistry()
        self.buffer = EventBuffer(MAX_EVENTS if max_events is None else max_events, self.color_registry)
        self.color_roles: list[ColorRole] = []
        self.entry_keys: list[EntryKey] = []
        self.max_events = self.buffer.capacity
        self.topology_generation = 0
        self._description_widths: deque[int] = deque()
        self._width_counts: Counter[int] = Counter()
        self._minimum_entity_span = 0

    @property
    def description_width(self) -> int:
        """Return the longest visible description, not a historical high-water."""
        return max(self._width_counts, default=0)

    @property
    def entity_width(self) -> int:
        return next(reversed(self.slots.values()))[1]

    @property
    def entity_leading(self) -> int:
        """Title-world origin of the arrow cells, just after the first lifeline."""
        return next(iter(self.centers.values())) + 1

    @property
    def entity_trailing(self) -> int:
        return self.entity_width - next(reversed(self.centers.values()))

    @property
    def entity_extent(self) -> int:
        """Cells between the outer lifelines, excluding their shared dividers."""
        return next(reversed(self.centers.values())) - self.entity_leading

    def fit_lanes(self, width: int) -> None:
        """Fill a fitting viewport between its dividers without narrowing lanes."""
        self._minimum_entity_span = width + 1

    @property
    def entities(self) -> tuple[Entity, ...]:
        labels = [
            (peer, single_line(peer), "sip")
            for peer in self.peers
            if peer not in (self.primary, self.failover)
        ]
        if self.failover and self.failover != self.primary:
            labels.append((self.failover, single_line(self.failover), "sip"))
        if self.primary:
            labels.append((self.primary, single_line(self.primary), "sip"))
        elif self.failover:
            labels.append(("sip:pending", "SIP peer", "sip"))
        if not labels:
            labels.append(("sip:pending", "SIP peer", "sip"))
        labels.append(("ATA", "ATA", "ata"))
        labels.extend(
            (key, label, "analog")
            for key, label in sorted(
                self.ports.items(),
                key=lambda item: int(item[0].removeprefix("PORT")),
            )
        )
        return tuple(
            Entity(key, label, kind, max(LANE_WIDTH, cell_len(label) + 2))
            for key, label, kind in labels
        )

    @property
    def title_rows(self) -> dict[str, int]:
        entities = self.entities
        ata_index = next(index for index, entity in enumerate(entities) if entity.key == "ATA")
        return {
            entity.key: 1 if (index - ata_index) % 2 == 0 else 0
            for index, entity in enumerate(entities)
        }

    @property
    def centers(self) -> dict[str, int]:
        return {
            key: start + (end - start) // 2
            for key, (start, end) in self.slots.items()
        }

    @property
    def slots(self) -> dict[str, tuple[int, int]]:
        """Title/control slots, with spare viewport cells distributed between lanes."""
        entities = self.entities
        natural_span = (
            sum(entity.width for entity in entities[:-1])
            + entities[-1].width // 2
            - entities[0].width // 2
        )
        extra = max(0, self._minimum_entity_span - natural_span)
        x = 0
        slots: dict[str, tuple[int, int]] = {}
        for index, entity in enumerate(entities):
            start = x + extra * index // (len(entities) - 1)
            slots[entity.key] = start, start + entity.width
            x += entity.width
        return slots

    @property
    def description_start(self) -> int:
        return TIME_WIDTH + self.entity_width + 2

    @property
    def width(self) -> int:
        return self.description_start + self.description_width

    def learn_topology(self, event: LadderEvent) -> bool:
        """Learn only admitted entities, even when their rows are hidden."""
        changed = False
        if isinstance(event, SIPEvent):
            peer = event.src if event.dir == "in" else event.dst
            if peer not in self.peers:
                self.peers.append(peer)
                changed = True
        else:
            port = event.src if event.dir == "in" else event.dst
            if port.startswith("PORT") and port[4:].isdigit() and port not in self.ports:
                self.ports[port] = f"Analog {port[4:]}?"
                changed = True
        if changed:
            self.topology_generation += 1
        return changed

    def admit(self, event: LadderEvent) -> RetainedEntry | None:
        entry = self.buffer.admit(event)
        if entry is not None:
            self.learn_topology(event)
        return entry

    def add(self, event: LadderEvent) -> bool:
        """Unfiltered model-consumer convenience; never bypass admission."""
        generation = self.topology_generation
        entry = self.admit(event)
        if entry is not None:
            self.append_entries((entry,))
        return self.topology_generation != generation

    def append_entries(self, entries: Iterable[RetainedEntry]) -> None:
        for entry in entries:
            self.events.append(entry.event)
            self.color_roles.append(entry.role)
            self.entry_keys.append(entry.key)
            self._description_widths.append(entry.width)
            self._width_counts[entry.width] += 1

    def replace_entries(self, entries: Iterable[RetainedEntry]) -> None:
        """Replace visible content without reassigning roles or clearing storage."""
        self.events.clear()
        self.color_roles.clear()
        self.entry_keys.clear()
        self._description_widths.clear()
        self._width_counts.clear()
        self.append_entries(entries)

    def clear(self) -> None:
        """Clear display history without changing any entity identities."""
        self.buffer.clear()
        self.replace_entries(())

    def title_lines(self) -> tuple[Text, Text]:
        """Build two entity-world rows using terminal-cell-aware alignment."""
        rows = [Text(), Text()]
        title_rows = self.title_rows
        slots = self.slots
        previous_end = 0
        for entity in self.entities:
            start, end = slots[entity.key]
            for line in rows:
                line.append(" " * (start - previous_end))
            row = title_rows[entity.key]
            label = Text(entity.label)
            label.truncate(entity.width, overflow="ellipsis")
            label.align("center", entity.width)
            rows[row].append_text(label)
            rows[1 - row].append(" " * entity.width)
            previous_end = end
        return rows[0], rows[1]

    def header(self) -> Text:
        """Return an uncropped text representation for non-widget inspection."""
        upper, lower = self.title_lines()
        return (
            Text(" " * TIME_WIDTH)
            + upper
            + "\n"
            + " " * TIME_WIDTH
            + lower
            + "\n"
            + "─" * self.width
        )

    def route(self, event: LadderEvent) -> tuple[int, int, str] | None:
        centers = self.centers
        if isinstance(event, SIPEvent):
            peer = event.src if event.dir == "in" else event.dst
            source, destination = (peer, "ATA") if event.dir == "in" else ("ATA", peer)
            label = sip_label(event)
        else:
            source, destination = event.src, event.dst
            label = event.label
        if source not in centers or destination not in centers:
            return None
        return centers[source], centers[destination], single_line(label)

    def arrow_row(self, event: LadderEvent | None = None) -> Text:
        """Build one entity-world line without timestamp or description text."""
        cells = [" "] * self.entity_width
        for center in self.centers.values():
            cells[center] = "│"
        route = self.route(event) if event is not None else None
        if route is not None:
            source, destination, label = route
            left, right = sorted((source, destination))
            available = right - left - 3
            shaft = "═" if isinstance(event, FXSEvent) else "─"
            arrow_label = Text(label)
            arrow_label.truncate(available, overflow="ellipsis")
            arrow_label.align("center", available, character=shaft)
            arrow = (
                Text("◀" if destination < source else shaft)
                + arrow_label
                + ("▶" if destination > source else shaft)
            )
            return Text("".join(cells[: left + 1])) + arrow + "".join(cells[right:])
        return Text("".join(cells))

    def row(self, event: LadderEvent) -> Text:
        """Return an uncropped row for model consumers and diagnostics."""
        return Text(clock(event) + "│") + self.arrow_row(event) + "  " + single_line(event.descr)


def _pane_strip(
    console: Console,
    viewport: HorizontalViewport,
    timestamp: Text,
    entities: Text,
    description: Text,
    style: Style,
) -> Strip:
    """Crop independently measured cells, never a whole horizontally moving row."""
    geometry = viewport.geometry

    def crop(text: Text, offset: int, width: int) -> Strip:
        strip = Strip(list(text.render(console)), text.cell_len)
        return strip.crop_extend(offset, offset + width, style)

    return Strip.join(
        [
            crop(timestamp, 0, geometry.timestamp_width),
            crop(Text("│"), 0, 1),
            crop(
                entities,
                viewport.entity_leading + viewport.entity_offset,
                geometry.entity_width,
            ),
            crop(Text("│"), 0, 1),
            crop(
                description,
                viewport.description_offset,
                geometry.description_width,
            ),
        ]
    )


class EntityTitles(Widget):
    """Two uninterrupted title rows aligned with the ladder's entity viewport."""

    DEFAULT_CSS = """
    EntityTitles { height: 2; overflow: hidden hidden; text-style: bold; background: $surface; }
    """

    def __init__(self, model: LadderModel, viewport: HorizontalViewport) -> None:
        super().__init__(id="entity-header")
        self.model = model
        self.viewport = viewport

    def render_line(self, y: int) -> Strip:
        if y not in (0, 1):
            return Strip.blank(self.size.width, self.rich_style)

        title = self.model.title_lines()[y]
        entities = Strip(list(title.render(self.app.console)), title.cell_len).crop_extend(
            self.viewport.header_crop + self.viewport.entity_offset,
            self.viewport.header_crop + self.viewport.entity_offset + self.viewport.header_width,
            self.rich_style,
        )
        return (
            Strip.join([Strip.blank(self.viewport.header_start, self.rich_style), entities])
            .crop_extend(0, self.size.width, self.rich_style)
            .apply_style(self.rich_style)
        )


class LadderView(ScrollView, can_focus=True):
    """Only paint visible rows; keep selection and follow mode independent."""

    DEFAULT_CSS = """
    LadderView {
        height: 1fr; background: $surface;
        overflow-x: hidden; overflow-y: scroll; scrollbar-size-vertical: 1;
    }
    """
    BINDINGS = [
        Binding("up", "move(-1)", show=False),
        Binding("down", "move(1)", show=False),
        Binding("pageup", "page(-1)", show=False),
        Binding("pagedown", "page(1)", show=False),
        Binding("home", "first", show=False),
        Binding("end", "scroll_end", show=False),
        Binding("left", "app.pan(-8)", show=False),
        Binding("right", "app.pan(8)", show=False),
    ]

    class Changed(Message):
        """Selection, topology, or follow state has changed."""

        def __init__(self, *, topology: bool = False) -> None:
            super().__init__()
            self.topology = topology

    def __init__(
        self, model: LadderModel, viewport: HorizontalViewport | None = None, *,
        admit: Callable[[Iterable[LadderEvent]], None] | None = None,
    ) -> None:
        super().__init__(id="ladder")
        self.model = model
        self._admit_events = admit
        self.viewport = viewport or HorizontalViewport(PaneGeometry.for_window(80))
        self.selected = -1
        self.follow_tail = True
        self.configure_viewport()

    def _scroll_update(self, virtual_size: Size) -> None:
        # Textual repaints scrollbar tracks on every layout, even when only an
        # absolute notice changed. Keep those unrelated cells untouched unless
        # a scrollbar input really changed; normal scroll/style refreshes still
        # go through their own reactive watchers.
        state = (
            virtual_size, self.container_size, self.scroll_x, self.scroll_y,
            self.styles.overflow_x, self.styles.overflow_y,
            self.styles.scrollbar_size_horizontal, self.styles.scrollbar_size_vertical,
            self.show_horizontal_scrollbar, self.show_vertical_scrollbar,
        )
        if state == getattr(self, "_last_scroll_update", None):
            return
        super()._scroll_update(virtual_size)
        self._last_scroll_update = state

    def configure_viewport(self, geometry: PaneGeometry | None = None) -> None:
        """Update horizontal bounds without changing vertical follow/review."""
        geometry = geometry or self.viewport.geometry
        self.model.fit_lanes(geometry.entity_width)
        self.viewport.configure(
            geometry=geometry,
            entity_extent=self.model.entity_extent,
            description_extent=self.model.description_width,
            entity_leading=self.model.entity_leading,
            entity_trailing=self.model.entity_trailing,
        )
        self.virtual_size = Size(self.viewport.geometry.content_width, len(self.model.events))

    @property
    def selected_event(self) -> LadderEvent | None:
        if 0 <= self.selected < len(self.model.events):
            return self.model.events[self.selected]
        return None

    def append_events(self, batch: Iterable[LadderEvent]) -> None:
        """Route application/test seeding through the same authoritative gate."""
        if self._admit_events is not None:
            self._admit_events(batch)
            return
        changed = False
        for event in batch:
            changed = self.model.add(event) or changed
        self.configure_viewport()
        if self.follow_tail:
            self.action_follow()
        self.refresh()
        self.post_message(self.Changed(topology=changed))

    def append_entries(self, entries: Iterable[RetainedEntry]) -> None:
        self.model.append_entries(entries)
        self.configure_viewport()
        if self.follow_tail:
            self.action_follow()
        self.refresh()
        self.post_message(self.Changed())

    def replace_entries(self, entries: Iterable[RetainedEntry]) -> None:
        """Preserve reviewed identity or its nearest subsequent admitted entry."""
        selected_key = (
            self.model.entry_keys[self.selected]
            if 0 <= self.selected < len(self.model.entry_keys) else None
        )
        screen_row = self.selected - int(self.scroll_y)
        self.model.replace_entries(entries)
        self.configure_viewport()
        if self.follow_tail:
            self.action_follow()
        elif not self.model.events:
            self.selected = -1
            self.scroll_to(y=0, animate=False)
        else:
            keys = self.model.entry_keys
            self.selected = (
                keys.index(selected_key) if selected_key in keys
                else next((index for index, key in enumerate(keys)
                           if selected_key is None or key > selected_key), len(keys) - 1)
            )
            self.scroll_to(y=max(0, self.selected - screen_row), animate=False)
        self.refresh()
        self.post_message(self.Changed())

    def clear_events(self, *, retained: bool = True) -> None:
        if retained:
            self.model.clear()
        else:
            self.model.replace_entries(())
        self.configure_viewport()
        self.selected = -1
        self.follow_tail = True
        self.scroll_to(y=0, animate=False)
        self.refresh()
        self.post_message(self.Changed())

    def select_row(self, index: int, *, resume_at_tail: bool = False) -> None:
        if resume_at_tail and index >= len(self.model.events) - 1:
            self.action_follow()
            return
        self.follow_tail = False
        if self.model.events:
            self.selected = max(0, min(index, len(self.model.events) - 1))
            self.scroll_to_region(
                Region(0, self.selected, 1, 1),
                animate=False,
                x_axis=False,
            )
        else:
            self.selected = -1
        self.refresh()
        self.post_message(self.Changed())

    def action_move(self, delta: int) -> None:
        self.select_row(self.selected + delta, resume_at_tail=delta > 0)

    def action_page(self, delta: int) -> None:
        self.action_move(delta * max(1, self.scrollable_content_region.height - 1))

    def action_first(self) -> None:
        self.select_row(0)

    def action_scroll_end(self) -> None:
        """Keep native End scrolling and keyboard navigation in follow mode."""
        self.action_follow()

    def action_follow(self) -> None:
        self.follow_tail = True
        self.selected = len(self.model.events) - 1
        self.scroll_end(animate=False, x_axis=False)
        self.refresh()
        self.post_message(self.Changed())

    def _on_scroll_to(self, message: ScrollTo) -> None:
        if message.y is not None:
            self.follow_tail = False
            self.post_message(self.Changed())
        super()._on_scroll_to(message)

    def _on_scroll_up(self, event: ScrollUp) -> None:
        self.follow_tail = False
        self.post_message(self.Changed())
        super()._on_scroll_up(event)

    def _on_scroll_down(self, event: ScrollDown) -> None:
        self.follow_tail = False
        self.post_message(self.Changed())
        super()._on_scroll_down(event)

    def _on_mouse_scroll_up(self, event: events.MouseScrollUp) -> None:
        if not (event.ctrl or event.shift):
            self.follow_tail = False
            self.post_message(self.Changed())
        super()._on_mouse_scroll_up(event)

    def _on_mouse_scroll_down(self, event: events.MouseScrollDown) -> None:
        if not (event.ctrl or event.shift):
            self.follow_tail = False
            self.post_message(self.Changed())
        super()._on_mouse_scroll_down(event)

    def on_click(self, event: events.Click) -> None:
        self.focus()
        self.select_row(event.y + self.scroll_offset.y)

    def render_line(self, y: int) -> Strip:
        index = y + self.scroll_offset.y
        event = self.model.events[index] if index < len(self.model.events) else None
        text = self.model.arrow_row(event)
        route = self.model.route(event) if event is not None else None
        if route is not None:
            source, destination, _ = route
            palette = palette_for(dark=self.app.current_theme.dark)
            style = self.rich_style + Style(color=palette.color_for(self.model.color_roles[index]))
            end = len(text.plain) - (self.model.entity_width - max(source, destination))
            text.stylize(style, min(source, destination) + 1, end)
        strip = _pane_strip(
            self.app.console,
            self.viewport,
            Text(clock(event) if event is not None else ""),
            text,
            Text(single_line(event.descr) if event is not None else ""),
            self.rich_style,
        )
        if event is not None and index == self.selected:
            strip = strip.apply_style(Style(reverse=True))
        return strip.crop_extend(
            0, self.size.width, self.rich_style
        )
