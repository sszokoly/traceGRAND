"""Persistent, in-place Filter form; the app owns confirmed settings/evaluation."""

from __future__ import annotations

from textual import events, on
from textual.app import ComposeResult
from textual.containers import Center, Horizontal, Vertical
from textual.geometry import Region
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, Input, Static


HELP = (
    "-u    Display messages with From/To users\n"
    "-r    Display message containing pattern\n"
    "-nr   Exclude SIP REGISTER messages\n"
    "-no   Exclude SIP OPTIONS messages\n"
    "-nx   Exclude FXS events"
)


class FilterConfiguration(Widget, can_focus=True, inherit_bindings=False):
    class Submitted(Message):
        def __init__(self, text: str, generation: int) -> None:
            super().__init__()
            self.text, self.generation = text, generation

    class Edited(Message):
        """A draft edit/resize invalidates any outstanding candidate."""

        def __init__(self, generation: int) -> None:
            super().__init__()
            self.generation = generation

    class Closed(Message):
        """Discard unconfirmed edits and restore ladder focus."""

    DEFAULT_CSS = """
    FilterConfiguration {
        visibility: hidden; width: 1; height: 1; layer: trace-filter;
        position: absolute; background: transparent; padding: 0;
        overflow: hidden hidden;
    }
    FilterConfiguration #trace-filter-panel {
        width: 1fr; height: 1fr; padding: 0 2;
        border: round $accent; background: $surface; color: $foreground;
    }
    FilterConfiguration #trace-filter-title {
        height: 1; margin-bottom: 1; text-style: bold; content-align: center middle;
    }
    FilterConfiguration #trace-filter-help { height: 5; }
    FilterConfiguration #trace-filter-example { height: 2; margin-top: 1; }
    FilterConfiguration #trace-filter-row { height: 1; margin-top: 1; }
    FilterConfiguration #trace-filter-label { width: 8; height: 1; }
    FilterConfiguration Input, FilterConfiguration Input:focus {
        width: 1fr; height: 1; min-height: 1; border: none;
        padding: 0; margin: 0; background: $surface; color: $foreground;
    }
    FilterConfiguration #trace-filter-error { height: 1; color: $error; }
    FilterConfiguration Center { height: 1; margin-top: 1; }
    FilterConfiguration Button {
        height: 1; min-height: 1; min-width: 9; border: none; margin: 0; padding: 0 1;
    }
    FilterConfiguration #trace-filter-warning {
        display: none; width: 1fr; height: 1fr;
        content-align: center middle; background: $surface; color: $foreground;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        self._is_open = False
        self._draft = ""
        self.busy = False
        self.generation = 0

    def compose(self) -> ComposeResult:
        with Vertical(id="trace-filter-panel"):
            yield Static("Filters", id="trace-filter-title")
            yield Static(HELP, markup=False, id="trace-filter-help")
            yield Static("For example:\n-u 933|911 -no -nr", markup=False, id="trace-filter-example")
            with Horizontal(id="trace-filter-row"):
                yield Static("Filter: ", id="trace-filter-label")
                yield Input(select_on_focus=False, id="trace-filter-input")
            yield Static("", markup=False, id="trace-filter-error")
            with Center():
                yield Button("OK", id="filter-confirm", variant="primary", compact=True)
        yield Static("Resize terminal to at least 80 × 24.\nEsc to cancel", id="trace-filter-warning")

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def input(self) -> Input:
        return self.query_one("#trace-filter-input", Input)

    @property
    def ok_button(self) -> Button:
        return self.query_one("#filter-confirm", Button)

    @property
    def supported(self) -> bool:
        return self.app.size.width >= 80 and self.app.size.height >= 24

    def open(self, confirmed: str, error: str = "") -> None:
        if self.is_open:
            return
        self.generation += 1
        self._is_open = True
        self._draft = confirmed
        self.input.value = confirmed
        self.input.cursor_position = len(confirmed)
        self.show_error(error)
        self.app.capture_mouse(None)
        self.visible = True
        self._place()

    def on_mount(self) -> None:
        self.screen.screen_layout_refresh_signal.subscribe(self, lambda _: self._place())

    def _place(self) -> None:
        if not self.is_mounted or not self.is_open:
            return
        self.query_one("#trace-filter-panel").display = self.supported
        self.query_one("#trace-filter-warning").display = not self.supported
        if self.supported:
            region = Region(2, (self.app.size.height - 17) // 2, self.app.size.width - 4, 17)
        else:
            region = self.app.size.region
            if self.busy:
                self.generation += 1
                self.set_busy(False)
                self.post_message(self.Edited(self.generation))
        self.styles.width, self.styles.height = region.width, region.height
        self.styles.offset = (region.x, region.y)
        self._ensure_focus()

    def _targets(self) -> list[Widget]:
        return [self.input] if self.busy else [self.input, self.ok_button]

    def _ensure_focus(self) -> None:
        if not self.supported:
            self.focus(scroll_visible=False)
        elif self.app.focused not in self._targets():
            self.input.focus(scroll_visible=False)

    def set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.ok_button.disabled = busy
        self._ensure_focus()

    def show_error(self, error: str) -> None:
        self.query_one("#trace-filter-error", Static).update(error)
        self.set_busy(False)

    @on(Input.Changed)
    def _changed(self, message: Input.Changed) -> None:
        message.stop()
        if self.is_open and message.value == self.input.value and message.value != self._draft:
            self._draft = message.value
            self.generation += 1
            self.show_error("")
            self.post_message(self.Edited(self.generation))

    async def handle_key(self, event: events.Key) -> bool:
        """Use only local native bindings; never re-enter app priority bindings."""
        event.stop()
        event.prevent_default()
        if event.key == "escape":
            self.close()
        elif self.is_open and self.supported:
            self._ensure_focus()
            if event.key == "enter":
                self.submit()
            elif event.key in {"tab", "shift+tab"}:
                targets = self._targets()
                index = targets.index(self.app.focused) if self.app.focused in targets else 0
                targets[(index + (1 if event.key == "tab" else -1)) % len(targets)].focus(
                    scroll_visible=False,
                )
            elif self.app.focused is self.input:
                bindings = self.input._bindings.key_to_bindings.get(event.key, ())
                if bindings:
                    await self.app.run_action(bindings[0].action, default_namespace=self.input)
                elif event.is_printable:
                    self.input._forward_event(events.Key(event.key, event.character))
            elif event.key == "space":
                self.submit()
        return True

    def handle_paste(self, event: events.Paste) -> None:
        event.stop()
        event.prevent_default()
        if self.is_open and self.supported:
            self.input.focus(scroll_visible=False)
            self.input._forward_event(events.Paste(event.text))

    def on_key(self, event: events.Key) -> None:
        event.stop()
        event.prevent_default()

    def on_mouse_down(self) -> None:
        self._ensure_focus()

    def on_focus(self) -> None:
        if self.is_open and self.supported:
            self._ensure_focus()

    @on(Input.Submitted)
    def _input_submitted(self, message: Input.Submitted) -> None:
        message.stop()
        self.submit()

    @on(Button.Pressed, "#filter-confirm")
    def _ok_pressed(self, message: Button.Pressed) -> None:
        message.stop()
        self.submit()

    def submit(self) -> None:
        if self.is_open and self.supported and not self.busy:
            # Read the control directly: its Changed message may still be queued.
            self._draft = self.input.value
            self.set_busy(True)
            self.post_message(self.Submitted(self._draft, self.generation))

    def close(self) -> None:
        if not self.is_open:
            return
        self.generation += 1
        self.app.capture_mouse(None)
        self.visible = False
        self.styles.width = self.styles.height = 1
        self.styles.offset = (0, 0)
        self._is_open = False
        self._draft = ""
        self.busy = False
        self.post_message(self.Closed())
