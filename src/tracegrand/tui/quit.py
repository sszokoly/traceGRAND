"""In-place quit confirmation and shutdown status over the visible dashboard."""

from textual import events
from textual.app import ComposeResult
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Static


class QuitConfirm(Widget, can_focus=True, inherit_bindings=False):
    """Keep Y/N confirmation in place, without replacing or dimming the screen."""

    class Answered(Message):
        def __init__(self, confirmed: bool) -> None:
            super().__init__()
            self.confirmed = confirmed

    DEFAULT_CSS = """
    QuitConfirm {
        visibility: hidden; width: 1; height: 1;
        layer: trace-quit; position: absolute;
        background: transparent; padding: 0; overflow: hidden hidden;
    }
    QuitConfirm #quit-confirm {
        width: 1fr; height: 1fr; border: round $accent;
        background: $surface; color: $foreground; content-align: center middle;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        self.is_open = False
        self.shutting_down = False

    def compose(self) -> ComposeResult:
        yield Static("Confirm quit? Y/N", markup=False, id="quit-confirm")

    def on_mount(self) -> None:
        self.screen.screen_layout_refresh_signal.subscribe(self, lambda _: self._place())

    def open(self) -> None:
        if self.is_open:
            return
        self.is_open = True
        self.app.capture_mouse(None)
        self.visible = True
        self._place()

    def show_shutdown(self) -> None:
        """Replace confirmation with a persistent, non-dismissible status box."""
        if self.shutting_down or not self.is_mounted:
            return
        self.shutting_down = True
        self.is_open = True
        self.query_one("#quit-confirm", Static).update("Shutting down")
        self.app.capture_mouse(None)
        self.visible = True
        self._place()

    def _place(self) -> None:
        if not self.is_mounted or not self.is_open:
            return
        size = self.app.size
        width = min(21 if self.shutting_down else 30, size.width)
        height = min(3, size.height)
        self.styles.width, self.styles.height = width, height
        self.styles.offset = ((size.width - width) // 2, (size.height - height) // 2)
        if self.app.focused is not self:
            self.focus(scroll_visible=False)

    async def handle_key(self, event: events.Key) -> bool:
        """Consume all modal input before dashboard or global shortcuts run."""
        event.stop()
        event.prevent_default()
        if self.shutting_down:
            return True
        if event.key in {"y", "Y"}:
            self.dismiss(True)
        elif event.key in {"n", "N", "escape"}:
            self.dismiss(False)
        elif self.is_open:
            self.focus(scroll_visible=False)
        return True

    def dismiss(self, confirmed: bool) -> None:
        if not self.is_open or self.shutting_down:
            return
        self.app.capture_mouse(None)
        # Retain the layout slot/paint order, and release hidden virtual bounds.
        self.visible = False
        self.styles.width = self.styles.height = 1
        self.styles.offset = (0, 0)
        self.is_open = False
        self.post_message(self.Answered(confirmed))
