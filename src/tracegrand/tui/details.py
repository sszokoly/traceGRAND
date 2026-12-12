"""Read-only, in-place SIP message and FXS description details."""

from __future__ import annotations

import re

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.geometry import Region, Size
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Static

from ..events import FXSEvent, SIPEvent
from .viewport import MINIMUM_WIDTH


DETAIL_SURFACE = "#101018"
DETAIL_TEXT = "#ffffff"
DETAIL_HEADER = "#ff55ff"
DETAIL_SDP = "#90ee90"
DETAIL_BORDER = "#8a8a9a"
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+:")


def detail_region(
    dashboard: Region, ladder: Region, terminal: Size, *, preferred_height: int | None = None,
    minimum_height: int = 5,
) -> Region | None:
    """Center a content-height panel within minimum-clearance outer bounds.

    Margins are two columns from outer dashboard edges and one row from each
    ladder-body edge at maximum height, not mandatory full-height placement.
    Borders/divider/padding/scrollbar consume space *inside* the result. Without
    a preferred height, return the available bounds for measuring content.
    The default minimum includes SIP's header/divider; headerless FXS uses three.
    """
    if (
        terminal.width < MINIMUM_WIDTH
        or terminal.height < 24
        or dashboard.width < MINIMUM_WIDTH
        or ladder.height < minimum_height + 2
    ):
        return None
    maximum_height = ladder.height - 2
    height = (
        maximum_height if preferred_height is None
        else min(maximum_height, max(minimum_height, preferred_height))
    )
    panel = Region(
        dashboard.x + 2, ladder.y + (ladder.height - height) // 2,
        dashboard.width - 4, height,
    )
    screen = Region(0, 0, terminal.width, terminal.height)
    if not all(region.contains_region(panel) for region in (screen, dashboard, ladder)):
        return None
    return panel


def _safe_display(value: str) -> str:
    """Keep printable text/newlines, expand tabs at eight columns, expose controls."""
    def visible(char: str) -> str:
        if char in "\n\t" or char.isprintable():
            return char
        code = ord(char)
        if code < 32:
            return chr(0x2400 + code)
        return "␡" if code == 127 else "�"

    return "".join(visible(char) for char in value).expandtabs(8)


def endpoint_header(event: SIPEvent) -> str:
    """Show actual event ports/protocol, bracketing IPv6 addresses exactly once."""
    def endpoint(host: str, port: int) -> str:
        if ":" in host and not (host.startswith("[") and host.endswith("]")):
            host = f"[{host}]"
        return f"{host}:{port}"

    return _safe_display(
        f"{endpoint(event.src, event.src_port)} "
        f"-{event.proto}-> {endpoint(event.dst, event.dst_port)}"
    ).replace("\n", "␊")


def _has_sdp(head: str) -> bool:
    """Classify only for display; ambiguous metadata never hides/rejects a body."""
    fields: list[tuple[str, str]] = []
    for line in head.split("\n")[1:]:
        if line.startswith((" ", "\t")) and fields:
            name, value = fields[-1]
            fields[-1] = name, value + " " + line.strip()
        elif _HEADER_NAME.match(line):
            name, _, value = line.partition(":")
            fields.append((name.lower(), value.strip()))
    lengths = {value for name, value in fields if name in {"content-length", "l"}}
    if not lengths or any(re.fullmatch(r"[0-9]+", value) is None for value in lengths):
        return False
    # No int conversion: even a huge displayed length must not become validation.
    normalized_lengths = {value.lstrip("0") or "0" for value in lengths}
    media_types = {
        value.partition(";")[0].strip().lower()
        for name, value in fields if name in {"content-type", "c"}
    }
    return (
        len(normalized_lengths) == 1
        and normalized_lengths != {"0"}
        and media_types == {"application/sdp"}
    )


def sip_message_text(wire: str) -> Text:
    """Style literal SIP text before soft wrapping, without altering stored bytes.

    CRLF becomes a display newline; tabs and unsafe controls are display-only
    transformations. Header continuations stay white, and body colons never
    acquire header-name styling. This is presentation, not SIP validation.
    """
    display = _safe_display(wire.replace("\r\n", "\n"))
    text = Text(display, style=DETAIL_TEXT, overflow="fold", no_wrap=False, end="")
    head, separator, _ = display.partition("\n\n")
    lines = head.split("\n")
    offset = len(lines[0]) + 1
    for line in lines[1:]:
        if match := _HEADER_NAME.match(line):
            text.stylize(DETAIL_HEADER, offset, offset + match.end())
        offset += len(line) + 1
    if separator and _has_sdp(head):
        text.stylize(DETAIL_SDP, len(head) + len(separator), len(display))
    return text


def fxs_description_text(description: str) -> Text:
    """Display only the stored description, safely and without SIP classification."""
    return Text(
        _safe_display(description.replace("\r\n", "\n")),
        style=DETAIL_TEXT, overflow="fold", no_wrap=False, end="",
    )


class DetailBody(VerticalScroll, inherit_bindings=False):
    """Shared vertical-only viewport; native horizontal overflow stays unavailable."""

    DEFAULT_CSS = """
    DetailBody {
        width: 1fr; height: 1fr; min-width: 0;
        overflow: hidden auto; scrollbar-size-vertical: 1;
    }
    """
    BINDINGS = [
        Binding("up", "move(-1)", show=False),
        Binding("down", "move(1)", show=False),
        Binding("pageup", "page(-1)", show=False),
        Binding("pagedown", "page(1)", show=False),
        Binding("home", "first", show=False),
        Binding("end", "last", show=False),
        Binding("left,right,ctrl+pageup,ctrl+pagedown", "noop", show=False),
    ]

    def validate_scroll_x(self, value: float) -> float:
        return 0.0

    def validate_scroll_target_x(self, value: float) -> float:
        return 0.0

    def action_move(self, rows: int) -> None:
        self.scroll_to(y=self.scroll_y + rows, animate=False)

    def action_page(self, pages: int) -> None:
        self.action_move(pages * max(1, self.scrollable_content_region.height - 1))

    def action_first(self) -> None:
        self.scroll_home(animate=False, x_axis=False)

    def action_last(self) -> None:
        self.scroll_end(animate=False, x_axis=False)

    def action_noop(self) -> None:
        pass

    def action_scroll_left(self) -> None:
        pass

    def action_scroll_right(self) -> None:
        pass

    def action_page_left(self) -> None:
        pass

    def action_page_right(self) -> None:
        pass

    def _on_mouse_scroll_left(self, event: events.MouseScrollLeft) -> None:
        event.stop()

    def _on_mouse_scroll_right(self, event: events.MouseScrollRight) -> None:
        event.stop()

    def _on_mouse_scroll_up(self, event: events.MouseScrollUp) -> None:
        if not (event.ctrl or event.shift):
            super()._on_mouse_scroll_up(event)
        event.stop()

    def _on_mouse_scroll_down(self, event: events.MouseScrollDown) -> None:
        if not (event.ctrl or event.shift):
            super()._on_mouse_scroll_down(event)
        event.stop()


class SIPDetailBody(DetailBody):
    """SIP viewport, retaining its existing type and style selectors."""


class FXSDetailBody(DetailBody):
    """Description viewport, with scrolling only when its content overflows."""


class SIPMessageDetails(Widget, can_focus=True, inherit_bindings=False):
    """A persistent, bounded overlay on the still-running dashboard screen."""

    class Closed(Message):
        """Details have hidden and released the inspected message."""

    DEFAULT_CSS = f"""
    SIPMessageDetails {{
        visibility: hidden; width: 1; height: 1;
        layer: sip-details; position: absolute;
        background: transparent; padding: 0; overflow: hidden hidden;
    }}
    SIPMessageDetails #sip-details-panel {{
        width: 1fr; height: 1fr;
        border: solid {DETAIL_BORDER}; background: {DETAIL_SURFACE};
        color: {DETAIL_TEXT}; padding: 0;
    }}
    SIPMessageDetails #sip-details-header {{
        width: 1fr; height: auto; color: {DETAIL_TEXT}; background: {DETAIL_SURFACE};
        border-bottom: solid {DETAIL_BORDER}; content-align: center middle;
    }}
    SIPMessageDetails SIPDetailBody {{
        background: {DETAIL_SURFACE}; color: {DETAIL_TEXT};
    }}
    SIPMessageDetails #sip-details-message {{
        width: 1fr; min-width: 0; height: auto; overflow: hidden hidden;
        background: {DETAIL_SURFACE}; color: {DETAIL_TEXT};
    }}
    SIPMessageDetails #sip-details-warning {{
        display: none; width: 1fr; height: 1fr; content-align: center middle;
        background: {DETAIL_SURFACE}; color: {DETAIL_TEXT};
    }}
    """

    def __init__(self) -> None:
        super().__init__()
        self.event: SIPEvent | None = None
        self.message_text = Text()
        self._dashboard: Widget | None = None
        self._ladder: Widget | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="sip-details-panel"):
            yield Static("", markup=False, id="sip-details-header")
            with SIPDetailBody(id="sip-details-body"):
                yield Static("", markup=False, id="sip-details-message")
        yield Static(
            "Resize terminal to at least 80 × 24.\nEnter / Esc to close",
            markup=False, id="sip-details-warning",
        )

    @property
    def body(self) -> SIPDetailBody:
        return self.query_one(SIPDetailBody)

    @property
    def is_open(self) -> bool:
        return self.event is not None

    def open(self, event: SIPEvent, dashboard: Widget, ladder: Widget) -> None:
        """Pin a selection without mounting widgets or changing the screen stack."""
        if self.is_open:
            return
        self.event = event
        self.message_text = sip_message_text(event.body)
        self._dashboard, self._ladder = dashboard, ladder
        self.query_one("#sip-details-header", Static).update(
            Text(endpoint_header(event), style=DETAIL_TEXT, justify="center",
                 overflow="fold", no_wrap=False, end=""),
        )
        self.query_one("#sip-details-message", Static).update(self.message_text)
        self.app.capture_mouse(None)
        self.visible = True
        self._place()
        self.body.scroll_to(y=0, animate=False, immediate=True, force=True)

    def on_mount(self) -> None:
        self.screen.screen_layout_refresh_signal.subscribe(self, lambda _: self.reposition())

    def reposition(self) -> None:
        """Remeasure after the dashboard has completed a terminal resize."""
        if self.is_open:
            self._place()

    def _place(self) -> None:
        """Measure wrapped content, cap its height, and center within the ladder."""
        if not self.is_mounted or not self.is_open:
            return
        assert self._dashboard is not None and self._ladder is not None
        region = detail_region(self._dashboard.region, self._ladder.region, self.app.size)
        panel = self.query_one("#sip-details-panel")
        panel.display = region is not None
        self.query_one("#sip-details-warning").display = region is None
        if region is not None:
            header = self.query_one("#sip-details-header", Static)
            message = self.query_one("#sip-details-message", Static)
            body = self.body
            inner = Size(
                region.width - panel.styles.gutter.width,
                region.height - panel.styles.gutter.height,
            )
            # Use the same cell-aware measurement as actual rendering, without
            # reserving a scrollbar for a message that fits at the full width.
            header_height = max(1, header.get_content_height(
                inner, self.app.size, inner.width - header.styles.gutter.width,
            ))
            message_height = max(1, message.get_content_height(
                inner, self.app.size,
                inner.width - body.styles.gutter.width - message.styles.gutter.width,
            ))
            preferred_height = (
                panel.styles.gutter.height + header.styles.gutter.height
                + body.styles.gutter.height + message.styles.gutter.height
                + header_height + message_height
            )
            # Growing from a scrolled layout must release the old scrollbar:
            # its reserved column could otherwise wrap a fitting line again.
            body.styles.overflow_y = "hidden" if preferred_height <= region.height else "auto"
            region = detail_region(
                self._dashboard.region, self._ladder.region, self.app.size,
                preferred_height=preferred_height,
            )
            assert region is not None
        else:
            region = self.app.size.region
        # Bound the overlay itself, not a full-screen transparent container.
        # Only this rectangle needs exposing/repainting on open and close.
        self.styles.width = region.width
        self.styles.height = region.height
        self.styles.offset = (region.x, region.y)
        self._focus_content()
        self.call_after_refresh(self._clamp_scroll)

    def _focus_content(self) -> None:
        target = self.body if self.query_one("#sip-details-panel").display else self
        if self.app.focused is not target:
            target.focus(scroll_visible=False)

    def _clamp_scroll(self) -> None:
        if self.is_mounted and self.is_open:
            self.body.scroll_to(y=min(self.body.scroll_y, self.body.max_scroll_y), animate=False)

    async def handle_key(self, event: events.Key) -> bool:
        """Consume all modal keys before dashboard or global bindings can run."""
        event.stop()
        event.prevent_default()
        if event.key in {"enter", "escape"}:
            self.action_close()
        elif self.is_open:
            self._focus_content()
            if self.query_one("#sip-details-panel").display:
                for binding in Binding.make_bindings(self.body.BINDINGS):
                    if event.key == binding.key:
                        await self.body.run_action(binding.action)
                        break
        return True

    def on_mouse_down(self) -> None:
        self._focus_content()

    def action_close(self) -> None:
        if not self.is_open:
            return
        self.app.capture_mouse(None)
        # Keep the layout slot stable: display:none renumbers siblings' paint
        # order and invalidates the dashboard even though it hasn't changed.
        self.visible = False
        # An invisible absolute widget still contributes to virtual bounds.
        # Don't leave a large old rectangle behind when the terminal shrinks.
        self.styles.width = self.styles.height = 1
        self.styles.offset = (0, 0)
        self.event = None
        self.message_text = Text()
        self.query_one("#sip-details-header", Static).update("")
        self.query_one("#sip-details-message", Static).update("")
        self.post_message(self.Closed())


class FXSMessageDetails(Widget, can_focus=True, inherit_bindings=False):
    """A pinned FXS description on the dashboard, without metadata chrome."""

    class Closed(Message):
        """Details have hidden and released the inspected FXS event."""

    DEFAULT_CSS = f"""
    FXSMessageDetails {{
        visibility: hidden; width: 1; height: 1;
        layer: fxs-details; position: absolute;
        background: transparent; padding: 0; overflow: hidden hidden;
    }}
    FXSMessageDetails #fxs-details-panel {{
        width: 1fr; height: 1fr;
        border: solid {DETAIL_BORDER}; background: {DETAIL_SURFACE};
        color: {DETAIL_TEXT}; padding: 0;
    }}
    FXSMessageDetails FXSDetailBody {{
        background: {DETAIL_SURFACE}; color: {DETAIL_TEXT};
    }}
    FXSMessageDetails #fxs-details-message {{
        width: 1fr; min-width: 0; height: auto; overflow: hidden hidden;
        background: {DETAIL_SURFACE}; color: {DETAIL_TEXT};
    }}
    FXSMessageDetails #fxs-details-warning {{
        display: none; width: 1fr; height: 1fr; content-align: center middle;
        background: {DETAIL_SURFACE}; color: {DETAIL_TEXT};
    }}
    """

    def __init__(self) -> None:
        super().__init__()
        self.event: FXSEvent | None = None
        self.message_text = Text()
        self._dashboard: Widget | None = None
        self._ladder: Widget | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="fxs-details-panel"):
            with FXSDetailBody(id="fxs-details-body"):
                yield Static("", markup=False, id="fxs-details-message")
        yield Static(
            "Resize terminal to at least 80 × 24.\nEnter / Esc to close",
            markup=False, id="fxs-details-warning",
        )

    @property
    def body(self) -> FXSDetailBody:
        return self.query_one(FXSDetailBody)

    @property
    def is_open(self) -> bool:
        return self.event is not None

    def open(self, event: FXSEvent, dashboard: Widget, ladder: Widget) -> None:
        """Pin only this event's description without replacing the dashboard."""
        if self.is_open:
            return
        self.event = event
        self.message_text = fxs_description_text(event.descr)
        self._dashboard, self._ladder = dashboard, ladder
        self.query_one("#fxs-details-message", Static).update(self.message_text)
        self.app.capture_mouse(None)
        self.visible = True
        self._place()
        self.body.scroll_to(y=0, animate=False, immediate=True, force=True)

    def on_mount(self) -> None:
        self.screen.screen_layout_refresh_signal.subscribe(self, lambda _: self.reposition())

    def reposition(self) -> None:
        """Measure again only after the underlying dashboard layout settles."""
        if self.is_open:
            self._place()

    def _place(self) -> None:
        if not self.is_mounted or not self.is_open:
            return
        assert self._dashboard is not None and self._ladder is not None
        region = detail_region(
            self._dashboard.region, self._ladder.region, self.app.size, minimum_height=3,
        )
        panel = self.query_one("#fxs-details-panel")
        panel.display = region is not None
        self.query_one("#fxs-details-warning").display = region is None
        if region is not None:
            message, body = self.query_one("#fxs-details-message", Static), self.body
            inner = Size(
                region.width - panel.styles.gutter.width,
                region.height - panel.styles.gutter.height,
            )
            # Measure without a scrollbar first, including when growing from
            # an overflowing layout whose old scrollbar reserved a column.
            message_height = max(1, message.get_content_height(
                inner, self.app.size,
                inner.width - body.styles.gutter.width - message.styles.gutter.width,
            ))
            preferred_height = (
                panel.styles.gutter.height + body.styles.gutter.height
                + message.styles.gutter.height + message_height
            )
            body.styles.overflow_y = "hidden" if preferred_height <= region.height else "auto"
            region = detail_region(
                self._dashboard.region, self._ladder.region, self.app.size,
                preferred_height=preferred_height, minimum_height=3,
            )
            assert region is not None
        else:
            region = self.app.size.region
        self.styles.width = region.width
        self.styles.height = region.height
        self.styles.offset = (region.x, region.y)
        self._focus_content()
        self.call_after_refresh(self._clamp_scroll)

    def _focus_content(self) -> None:
        target = self.body if self.query_one("#fxs-details-panel").display else self
        if self.app.focused is not target:
            target.focus(scroll_visible=False)

    def _clamp_scroll(self) -> None:
        if self.is_mounted and self.is_open:
            self.body.scroll_to(y=min(self.body.scroll_y, self.body.max_scroll_y), animate=False)

    async def handle_key(self, event: events.Key) -> bool:
        """Consume input before it can reach dashboard or global bindings."""
        event.stop()
        event.prevent_default()
        if event.key in {"enter", "escape"}:
            self.action_close()
        elif self.is_open:
            self._focus_content()
            if self.query_one("#fxs-details-panel").display:
                for binding in Binding.make_bindings(self.body.BINDINGS):
                    if event.key == binding.key:
                        await self.body.run_action(binding.action)
                        break
        return True

    def on_mouse_down(self) -> None:
        self._focus_content()

    def action_close(self) -> None:
        if not self.is_open:
            return
        self.app.capture_mouse(None)
        # Preserve paint order and expose the current ladder, not a saved image.
        self.visible = False
        self.styles.width = self.styles.height = 1
        self.styles.offset = (0, 0)
        self.event = None
        self.message_text = Text()
        self.query_one("#fxs-details-message", Static).update("")
        self.post_message(self.Closed())
