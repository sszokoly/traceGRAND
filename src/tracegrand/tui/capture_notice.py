"""A persistent capture notification that never changes dashboard layout."""

from textual import events
from textual._compositor import ChopsUpdate
from textual.geometry import Region
from textual.timer import Timer
from textual.widgets import Static

from .capture import Severity


def clip_notice_update(update: ChopsUpdate) -> ChopsUpdate:
    """Restrict actual terminal writes to the compositor's dirty spans.

    Textual's partial-chop emitter crops the right edge but may write from the
    beginning of a restored underlying strip, before the declared left edge.
    Splitting those strips at both dirty edges keeps notice restoration local.
    """
    chops = list(update.chops)
    ends = list(update.chop_ends)
    rows: dict[int, list[tuple[int, int]]] = {}
    for y, left, right in update.spans:
        rows.setdefault(y, []).append((left, right))
    for y, spans in rows.items():
        fragments = {}
        fragment_ends = []
        for left, right in spans:
            for end, (start, strip) in zip(update.chop_ends[y], update.chops[y].items()):
                x1, x2 = max(start, left), min(end, right)
                if strip is not None and x1 < x2:
                    fragments[x1] = strip.crop(x1 - start, x2 - start)
                    fragment_ends.append(x2)
        chops[y] = fragments
        ends[y] = fragment_ends
    return ChopsUpdate(chops, update.spans, ends)


class CaptureNotice(Static, can_focus=False):
    """Replace/expire one bottom-right notice without mounting or docking.

    Like the other in-place dashboard overlays, a hidden one-cell absolute
    slot preserves compositor paint order. Only the old/new notice bounds
    need restoring when text, size, severity, or visibility changes.
    """

    DEFAULT_CSS = """
    CaptureNotice {
        visibility: hidden; position: absolute; layer: capture-notice;
        width: 1; height: 1; padding: 1 1;
        border-left: outer $success;
        background: $panel-lighten-1; color: $foreground;
        overflow: hidden hidden;
    }
    CaptureNotice.warning { border-left: outer $warning; }
    CaptureNotice.error { border-left: outer $error; }
    """

    def __init__(self) -> None:
        super().__init__("", markup=False, id="capture-notice")
        self.is_open = False
        self._generation = 0
        self._timer: Timer | None = None
        self._notice_closed = False
        self.paint_bounds: Region | None = None

    def on_mount(self) -> None:
        self.screen.screen_layout_refresh_signal.subscribe(self, lambda _: self._place())

    def show(self, message: str, severity: Severity = "information", *, timeout: float = 3.0) -> None:
        if self._notice_closed or not self.is_mounted:
            return
        self._stop_timer()
        self._generation += 1
        generation = self._generation
        self.update(message, layout=False)
        self.set_class(severity == "warning", "warning")
        self.set_class(severity == "error", "error")
        self.is_open = True
        self.visible = True
        self._place()
        self._timer = self.set_timer(timeout, lambda: self.expire(generation))

    def _place(self) -> None:
        if not self.is_mounted or not self.is_open:
            return
        size = self.app.size
        width = min(60, max(1, size.width // 2))
        content_height = self.get_content_height(size, size, max(1, width - 3))
        height = min(max(1, size.height - 1), content_height + 2)
        offset = (
            max(0, size.width - width - 2),
            max(0, size.height - height - 1),
        )
        bounds = Region(*offset, width, height)
        self.paint_bounds = bounds if self.paint_bounds is None else self.paint_bounds.union(bounds)
        self.styles.width, self.styles.height = width, height
        self.styles.offset = offset

    def _stop_timer(self) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None

    def expire(self, generation: int | None = None) -> None:
        """Ignore an old expiry queued just before its timer was replaced."""
        if generation is not None and generation != self._generation:
            return
        self._stop_timer()
        self._generation += 1
        self.is_open = False
        self.visible = False
        self.styles.width = self.styles.height = 1
        self.styles.offset = (0, 0)

    def on_click(self, event: events.Click) -> None:
        event.stop()
        self.expire()

    def close(self) -> None:
        if not self._notice_closed:
            self._notice_closed = True
            self.expire()

    def on_unmount(self) -> None:
        self.close()
