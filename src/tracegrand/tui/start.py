"""In-place Start configuration, with no capture or parser lifecycle ownership.

Up/Down highlights rows, Space toggles, and checkbox clicks edit the same draft.
Enter or enabled Start submits once; Escape discards edits from every control.
An empty draft disables Start. Only the app commits a valid submitted selection.
"""

from __future__ import annotations

from textual import events, on
from textual.app import ComposeResult
from textual.containers import Center, Vertical, VerticalScroll
from textual.geometry import Region
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, Checkbox, Static

from ..event_catalog import EventCatalog


class StartConfiguration(Widget, can_focus=True, inherit_bindings=False):
    """A persistent, bounded overlay with independently owned draft choices."""

    class Submitted(Message):
        def __init__(self, keys: frozenset[str], generation: int) -> None:
            super().__init__()
            self.keys = keys
            self.generation = generation

    class Closed(Message):
        """The overlay has hidden; keyboard focus can return to the ladder."""

    DEFAULT_CSS = """
    StartConfiguration {
        visibility: hidden; width: 1; height: 1;
        layer: trace-start; position: absolute;
        background: transparent; padding: 0; overflow: hidden hidden;
    }
    StartConfiguration #trace-start-panel {
        width: 1fr; height: 1fr; padding: 0 1;
        border: round $accent; background: $surface; color: $foreground;
    }
    StartConfiguration #trace-start-title {
        height: 1; margin-bottom: 1; text-style: bold; content-align: center middle;
    }
    StartConfiguration #start-event-list {
        height: 1fr; min-height: 1; overflow: hidden auto;
        scrollbar-size-vertical: 1;
    }
    StartConfiguration Checkbox {
        width: 1fr; height: 1; min-height: 1;
        border: none; padding: 0; margin: 0;
        content-align: center middle;
        background: $surface; color: $foreground;
    }
    StartConfiguration Checkbox.highlighted { text-style: reverse; }
    StartConfiguration Center { height: 1; margin-top: 1; }
    StartConfiguration Button {
        height: 1; min-height: 1; min-width: 9;
        border: none; margin: 0; padding: 0 1;
    }
    StartConfiguration #trace-start-warning {
        display: none; width: 1fr; height: 1fr; content-align: center middle;
        background: $surface; color: $foreground;
    }
    """

    def __init__(self, catalog: EventCatalog) -> None:
        super().__init__()
        self.catalog = catalog
        self._draft: set[str] = set()
        self._is_open = False
        self._submitted = False
        self.generation = 0
        self.highlighted = 0
        self._dashboard: Widget | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="trace-start-panel"):
            yield Static("Select Event Type", id="trace-start-title")
            with VerticalScroll(id="start-event-list"):
                for item in self.catalog.display:
                    yield Checkbox(
                        item.name, value=True, button_first=False, compact=True,
                        name=item.key, id=f"start-{item.key}",
                    )
            with Center():
                yield Button("Start", id="start-confirm", variant="primary", compact=True)
        yield Static(
            "Resize terminal to at least 80 × 24.\nEsc to cancel",
            id="trace-start-warning",
        )

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def draft_keys(self) -> frozenset[str]:
        return frozenset(self._draft)

    @property
    def checkboxes(self) -> list[Checkbox]:
        return list(self.query(Checkbox))

    @property
    def start_button(self) -> Button:
        return self.query_one("#start-confirm", Button)

    @property
    def supported(self) -> bool:
        return self.app.size.width >= 80 and self.app.size.height >= 24

    def open(self, confirmed: frozenset[str], dashboard: Widget) -> None:
        """Copy remembered keys without preparing files or invoking factories."""
        if self.is_open:
            return
        self.generation += 1
        self._is_open, self._submitted = True, False
        self._dashboard = dashboard
        self._draft = set(confirmed)
        self.highlighted = 0
        for checkbox in self.checkboxes:
            checkbox.value = checkbox.name in self._draft
        self._update_draft()
        self._highlight(0, focus=False)
        self.app.capture_mouse(None)
        self.visible = True
        self._place()
        self.query_one("#start-event-list").scroll_home(animate=False)

    def on_mount(self) -> None:
        self.screen.screen_layout_refresh_signal.subscribe(self, lambda _: self._place())

    def _place(self) -> None:
        if not self.is_mounted or not self.is_open:
            return
        assert self._dashboard is not None
        self.query_one("#trace-start-panel").display = self.supported
        self.query_one("#trace-start-warning").display = not self.supported
        if self.supported:
            bounds = self._dashboard.region
            width = min(bounds.width - 4, max(
                21, max((len(item.name) for item in self.catalog.display), default=0) + 9,
            ))
            height = min(bounds.height - 4, len(self.catalog.display) + 6)
            region = Region(
                bounds.x + (bounds.width - width) // 2,
                bounds.y + (bounds.height - height) // 2, width, height,
            )
        else:
            # A queued submission may have been rejected during this resize.
            # Recovery must leave the draft confirmable, not permanently busy.
            self._submitted = False
            region = self.app.size.region
        self.styles.width, self.styles.height = region.width, region.height
        self.styles.offset = (region.x, region.y)
        self._ensure_focus()

    def _targets(self) -> list[Widget]:
        targets: list[Widget] = list(self.checkboxes)
        if not self.start_button.disabled:
            targets.append(self.start_button)
        return targets

    def _ensure_focus(self) -> None:
        if not self.supported:
            self.focus(scroll_visible=False)
        elif self.app.focused not in self._targets():
            rows = self.checkboxes
            (rows[self.highlighted] if rows else self).focus(scroll_visible=False)

    def _highlight(self, index: int, *, focus: bool = True) -> None:
        rows = self.checkboxes
        self.highlighted = max(0, min(len(rows) - 1, index))
        for number, row in enumerate(rows):
            row.set_class(number == self.highlighted, "highlighted")
        if rows and focus:
            row = rows[self.highlighted]
            row.focus(scroll_visible=False)
            row.scroll_visible(animate=False)

    @on(events.DescendantFocus)
    def _row_focused(self, event: events.DescendantFocus) -> None:
        if self.is_open and isinstance(event.widget, Checkbox) and event.widget in self.checkboxes:
            self._highlight(self.checkboxes.index(event.widget), focus=False)

    def _update_draft(self) -> None:
        self._draft = {row.name for row in self.checkboxes if row.value and row.name is not None}
        self.start_button.disabled = not self._draft

    @on(Checkbox.Changed)
    def _checked(self, event: Checkbox.Changed) -> None:
        event.stop()
        if self.is_open:
            self._update_draft()

    def on_mouse_down(self) -> None:
        # Clicking a disabled Start may focus its ancestor; keep rows reachable.
        self._ensure_focus()

    def on_focus(self) -> None:
        if self.is_open and self.supported:
            self._ensure_focus()

    async def handle_key(self, event: events.Key) -> bool:
        """Consume input before checkbox, Button, or dashboard key bindings."""
        event.stop()
        event.prevent_default()
        if event.key == "escape":
            self.close()
        elif self.is_open and self.supported:
            self._ensure_focus()
            if event.key == "enter":
                self.submit()
            elif event.key in {"up", "down"}:
                self._highlight(self.highlighted + (1 if event.key == "down" else -1))
            elif event.key == "space":
                if self.app.focused in self.checkboxes:
                    self.checkboxes[self.highlighted].toggle()
                    self._update_draft()
            elif event.key in {"tab", "shift+tab"}:
                targets = self._targets()
                if targets:
                    index = targets.index(self.app.focused) if self.app.focused in targets else 0
                    target = targets[(index + (1 if event.key == "tab" else -1)) % len(targets)]
                    target.focus(scroll_visible=False)
                    target.scroll_visible(animate=False)
        return True

    @on(Button.Pressed, "#start-confirm")
    def _start_pressed(self, message: Button.Pressed) -> None:
        message.stop()
        self.submit()

    def submit(self) -> None:
        if not self.is_open or self._submitted or not self.supported:
            return
        self._update_draft()
        try:
            self.catalog.resolve(self._draft)
        except ValueError:
            return
        self._submitted = True
        self.post_message(self.Submitted(self.draft_keys, self.generation))

    def close(self) -> None:
        if not self.is_open:
            return
        self.app.capture_mouse(None)
        # Preserve the layout slot/paint order, but release old virtual bounds.
        self.visible = False
        self.styles.width = self.styles.height = 1
        self.styles.offset = (0, 0)
        self._is_open = False
        self._draft.clear()
        self.post_message(self.Closed())
