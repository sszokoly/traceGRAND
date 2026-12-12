"""Textual dashboard and lifecycle for the file-backed event ladder."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable
from contextlib import aclosing
import os
from pathlib import Path
import re
from typing import Protocol, Self

from rich.console import RenderableType
from rich.text import Text
from textual import events, on
from textual._compositor import ChopsUpdate
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.events import Resize
from textual.geometry import Region
from textual.message import Message
from textual.reactive import Reactive
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import Button, Input, Static
from textual.worker import Worker, WorkerCancelled

from ..ata import (
    ATAClient,
    ATAError,
    DEFAULT_BASE_URL,
    DEFAULT_PASSWORD,
    DEFAULT_USERNAME,
    PortStatusSnapshot,
)
from ..events import FXSEvent, SIPEvent, TraceEvent
from ..event_catalog import EVENT_CATALOG, EventCatalog
from ..event_modules import CaptureHeader, EventModuleFactory, HeaderObserver
from .. import syslog_receiver
from ..syslog_receiver import SyslogReceiver, SyslogReceiverError
from ..syslog_file import iter_syslog_events
from .ladder import EntityTitles, LadderEvent, LadderModel, LadderView, clock, port_labels
from .details import FXSMessageDetails, SIPMessageDetails
from .quit import QuitConfirm
from .start import StartConfiguration
from .buffer import RetainedEntry
from .filter_worker import ProjectionCoordinator
from .filter import FilterConfiguration
from .filtering import FilterError, parse_filter
from .capture import CaptureAction, CaptureClient, CaptureController, CaptureSnapshot, Severity
from .recording import RecordingAction, RecordingSnapshot
from .capture_notice import CaptureNotice, clip_notice_update
from .acquisition import (
    TraceSetupError, discover_syslog_destination, local_io, validate_live_output,
)
from .viewport import HorizontalViewport, PaneGeometry
from .registration import (
    RegistrationController, RegistrationSnapshot, RegistrationStatusRow, positive_seconds,
)
from .hardware import HardwareLayout


UPDATE_SECS = 10
PORT_STATUS_TIMEOUT_SECS = 3


class EventSource(Protocol):
    """One follower invocation with explicit, frozen per-session factories.

    Parser-backed sources must forward ``modules`` without replacing an empty
    tuple with defaults. Factories are invoked by the iterator, not the UI.
    """

    def __call__(
        self, path: Path, ready: asyncio.Event, *,
        modules: tuple[EventModuleFactory, ...],
    ) -> AsyncGenerator[TraceEvent, None]: ...


class TraceReceiver(Protocol):
    """The receiver lifecycle owned by one trace session."""

    async def start(self) -> object: ...

    async def stop(self) -> None: ...

    async def wait_closed(self) -> None: ...


class PreloadSource(Protocol):
    def __call__(
        self, path: Path, *, modules: tuple[EventModuleFactory, ...],
    ) -> AsyncGenerator[TraceEvent, None]: ...


ReceiverFactory = Callable[[Path], TraceReceiver]
StatusLoader = Callable[[], Awaitable[PortStatusSnapshot]]
_TIME_PREFIX = re.compile(
    r"(?:[01][0-9]|2[0-3])"
    r"(?::[0-5][0-9](?::[0-5][0-9](?:\.[0-9]{1,3})?)?)?\Z"
)


async def follow_capture(
    path: Path, ready: asyncio.Event, *, modules: tuple[EventModuleFactory, ...],
    on_header: HeaderObserver | None = None,
) -> AsyncGenerator[TraceEvent, None]:
    """Follow new records; optional metadata shares the same EOF/rotation boundary."""
    iterator = (
        iter_syslog_events(path, follow=True, ready=ready, modules=modules)
        if on_header is None else
        iter_syslog_events(path, follow=True, ready=ready, modules=modules, on_header=on_header)
    )
    async with aclosing(iterator) as stream:
        async for event in stream:
            yield event


def read_capture(
    path: Path, *, modules: tuple[EventModuleFactory, ...],
    on_header: HeaderObserver | None = None,
) -> AsyncGenerator[TraceEvent, None]:
    """One finite input pass, optionally observing headers without synthetic events."""
    if on_header is None:
        return iter_syslog_events(path, follow=False, modules=modules)
    return iter_syslog_events(path, follow=False, modules=modules, on_header=on_header)


def create_receiver(path: Path) -> SyslogReceiver:
    """Use the standalone receiver's rotation policy, with a fixed UDP 514 bind."""
    return SyslogReceiver(
        path,
        port=514,
        rotation_size=syslog_receiver.SIZE * 1_000_000,
        rotate=syslog_receiver.ROTATE,
    )


class GotoDialog(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "cancel", show=False)]
    DEFAULT_CSS = """
    GotoDialog { align: center middle; background: $background 65%; }
    #goto-box { width: 54; height: 3; border: round $accent; }
    #goto-input { border: none; height: 1; padding: 0 1; }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="goto-box"):
            yield Input(placeholder="Goto HH[:MM[:SS[.mmm]]] · Enter", id="goto-input")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    @on(Input.Submitted)
    def submitted(self, event: Input.Submitted) -> None:
        value = event.value.strip()
        if _TIME_PREFIX.fullmatch(value):
            self.dismiss(value)
        else:
            self.notify("Use HH, HH:MM, or HH:MM:SS[.mmm].", severity="warning")

    def action_cancel(self) -> None:
        self.dismiss(None)


class DetailsPlaceholder(ModalScreen[None]):
    BINDINGS = [Binding("escape,enter", "close", show=False)]
    DEFAULT_CSS = """
    DetailsPlaceholder { align: center middle; background: $background 65%; }
    #details-box { width: 58; height: auto; padding: 1 2; border: round $accent; }
    """

    def compose(self) -> ComposeResult:
        yield Static(
            "Message details\n\nFull details for this event type are not implemented yet."
            "\n\nEnter / Esc to close",
            id="details-box",
        )

    def action_close(self) -> None:
        self.dismiss(None)


class EntityControlsClip(Horizontal):
    """Clip a translated control row; native scrolling must not create an offset."""

    DEFAULT_CSS = "EntityControlsClip { height: 2; overflow: hidden hidden; }"

    def watch_scroll_x(self, old_value: float, new_value: float) -> None:
        super().watch_scroll_x(old_value, new_value)
        if new_value:
            self.scroll_x = 0


class DiagnosticControls(Horizontal):
    """Device-backed capture and single-button FXS recording controls."""

    DEFAULT_CSS = """
    DiagnosticControls { height: 2; }
    DiagnosticControls .diagnostic-cell { height: 2; }
    DiagnosticControls #control-world { height: 2; }
    DiagnosticControls Static { height: 1; content-align: center middle; }
    DiagnosticControls Button { width: 1fr; min-width: 6; height: 1; margin: 0; padding: 0 1; }
    DiagnosticControls #pcap-download:disabled { background: $surface; color: $text-muted; text-opacity: 100%; }
    """

    class RevealEntity(Message):
        def __init__(self, key: str) -> None:
            super().__init__()
            self.key = key

    class CaptureRequested(Message):
        def __init__(self, action: CaptureAction) -> None:
            super().__init__()
            self.action: CaptureAction = action

    class RecordingRequested(Message):
        def __init__(self, action: RecordingAction, port: int) -> None:
            super().__init__()
            self.action = action
            self.port = port

    def __init__(
        self, model: LadderModel, viewport: HorizontalViewport, capture: CaptureController,
    ) -> None:
        super().__init__(id="diagnostics")
        self.model = model
        self.viewport = viewport
        self.capture = capture
        self._button_entities: dict[str, str] = {}
        self._record_ports: dict[str, int] = {}

    def compose(self) -> ComposeResult:
        spacer = Static("", id="control-spacer")
        spacer.styles.width = self.viewport.header_start
        yield spacer
        tiles = []
        self._button_entities.clear()
        self._record_ports.clear()
        slots = self.model.slots
        previous_end = 0
        for index, entity in enumerate(self.model.entities):
            children = []
            if index == 0:
                snapshot = self.capture.snapshot
                children = [
                    Static("Capture"),
                    Button(
                        snapshot.label,
                        variant="error" if snapshot.running else "primary",
                        id="pcap-toggle",
                        compact=True,
                        disabled=not snapshot.toggle_enabled,
                        tooltip=snapshot.explanation,
                    ),
                ]
            elif entity.kind == "ata":
                children = [
                    Static("PCAP file"),
                    Button(
                        "Download", variant="primary", id="pcap-download", compact=True,
                        disabled=not self.capture.snapshot.download_enabled,
                        tooltip=self.capture.snapshot.explanation,
                    ),
                ]
            elif entity.kind == "analog":
                button_id = f"record-{entity.key}"
                port = int(entity.key.removeprefix("PORT"))
                self._record_ports[button_id] = port
                snapshot = self.capture.recording.snapshot
                children = [
                    Static("Recording"),
                    Button(
                        snapshot.label(port),
                        variant="error" if snapshot.label(port) == "Stop" else "primary",
                        id=button_id,
                        compact=True,
                        disabled=not snapshot.button_enabled(port),
                        tooltip=snapshot.explanation(port),
                    ),
                ]
            start, end = slots[entity.key]
            tile = Vertical(*children, id=f"control-cell-{index}", classes="diagnostic-cell")
            tile.styles.width = entity.width
            tile.styles.margin = (0, 0, 0, start - previous_end)
            previous_end = end
            tiles.append(tile)
            for child in children:
                if isinstance(child, Button) and child.id is not None:
                    self._button_entities[child.id] = entity.key
        world = Horizontal(*tiles, id="control-world")
        world.styles.width = self.model.entity_width
        world.styles.offset = (-self.viewport.header_crop - self.viewport.entity_offset, 0)
        clip = EntityControlsClip(world, id="control-viewport")
        clip.styles.width = self.viewport.header_width
        yield clip
        right = Static("", id="control-right")
        right.styles.width = self.viewport.geometry.window_width - 2 - self.viewport.header_end
        yield right

    def apply_capture(self) -> bool:
        """Change only existing buttons, returning whether focus needs repair."""
        snapshot = self.capture.snapshot
        lost_focus = False
        for button in self.query("#pcap-toggle, #pcap-download").results(Button):
            toggle = button.id == "pcap-toggle"
            disabled = not (snapshot.toggle_enabled if toggle else snapshot.download_enabled)
            lost_focus |= disabled and button.has_focus
            if toggle:
                button.label = snapshot.label
                button.variant = "error" if snapshot.running else "primary"
            button.disabled = disabled
            button.tooltip = snapshot.explanation
        return lost_focus

    def apply_recording(self) -> bool:
        """Apply only recording button changes; recomposition owns no lifecycle."""
        snapshot = self.capture.recording.snapshot
        lost_focus = False
        for button in self.query(Button):
            port = self._record_ports.get(button.id or "")
            if port is None:
                continue
            disabled = not snapshot.button_enabled(port)
            lost_focus |= disabled and button.has_focus
            button.label = snapshot.label(port)
            button.variant = "error" if snapshot.label(port) == "Stop" else "primary"
            button.disabled = disabled
            button.tooltip = snapshot.explanation(port)
        return lost_focus

    def apply_viewport(self) -> None:
        if self.query("#control-world"):
            self.query_one("#control-spacer").styles.width = self.viewport.header_start
            self.query_one("#control-viewport").styles.width = self.viewport.header_width
            self.query_one("#control-right").styles.width = (
                self.viewport.geometry.window_width - 2 - self.viewport.header_end
            )
            slots = self.model.slots
            previous_end = 0
            for index, entity in enumerate(self.model.entities):
                start, end = slots[entity.key]
                if self.query(f"#control-cell-{index}"):
                    tile = self.query_one(f"#control-cell-{index}")
                    tile.styles.margin = (0, 0, 0, start - previous_end)
                previous_end = end
            world = self.query_one("#control-world")
            world.styles.width = self.model.entity_width
            world.styles.offset = (-self.viewport.header_crop - self.viewport.entity_offset, 0)

    @on(events.DescendantFocus)
    def reveal_focused_control(self, event: events.DescendantFocus) -> None:
        key = self._button_entities.get(event.widget.id or "")
        if key is not None:
            self.post_message(self.RevealEntity(key))

    @on(Button.Pressed)
    def request_diagnostic(self, event: Button.Pressed) -> None:
        event.stop()
        button_id = event.button.id or ""
        if event.button.disabled:
            return
        if button_id in {"pcap-toggle", "pcap-download"}:
            if not event.button.disabled:
                action = (
                    "download" if button_id == "pcap-download"
                    else "stop" if self.capture.snapshot.running else "start"
                )
                self.post_message(self.CaptureRequested(action))
            return
        port = self._record_ports.get(button_id)
        if port is not None:
            self.post_message(self.RecordingRequested(self.capture.recording.snapshot.action(port), port))


class DashboardPanel(Vertical):
    """Changing a border subtitle must not invalidate the dashboard interior."""

    _updating_subtitle = False

    def update_subtitle(self, subtitle: str) -> None:
        if self.border_subtitle == subtitle:
            return
        self._updating_subtitle = True
        try:
            self.border_subtitle = subtitle
        finally:
            self._updating_subtitle = False

    def refresh(
        self, *regions: Region, repaint: bool = True,
        layout: bool = False, recompose: bool = False,
    ) -> Self:
        # Textual's border-title descriptor calls refresh() on the whole widget.
        # Keep its normal parsing/cache handling, but dirty only the bottom edge.
        if self._updating_subtitle and not regions and not layout and not recompose:
            offset, size = self.content_offset, self.outer_size
            regions = (Region(-offset.x, size.height - 1 - offset.y, size.width, 1),)
        return super().refresh(*regions, repaint=repaint, layout=layout, recompose=recompose)


class DashboardScreen(Screen[None]):
    """Let focus/blur and focus CSS repaint only the affected widgets."""

    # Screen's default focus reactive requests an additional full-screen
    # repaint. The dashboard surface itself doesn't render from focus state.
    focused: Reactive[Widget | None] = Reactive(None, repaint=False)


class TraceApp(App[None]):
    """Preload read-only input, then own live output and its receiver/follower."""

    TITLE = "traceGRAND"
    CSS = """
    $trace-stopped-text: white;
    $trace-running-text: black;

    Screen { background: $background; color: $foreground; }
    DashboardScreen { layers: base capture-notice sip-details fxs-details trace-start trace-filter trace-quit; }
    #dashboard { height: 1fr; border: round $primary; }
    #control-rule, #registration-rule, #title-rule, #body-rule { height: 1; color: $primary; }
    #menu { height: 1; background: $foreground; color: $background; }
    #trace-state { width: 12; height: 1; content-align: center middle; text-style: bold; background: $error; color: $trace-stopped-text; }
    #trace-state.running { background: $success; color: $trace-running-text; }
    #menu-divider { width: 1; height: 1; }
    #menu Button { width: auto; min-width: 8; height: 1; border: none; margin: 0 1 0 0; padding: 0; background: $foreground; color: $background; }
    #menu Button:focus { text-style: bold underline; }
    #size-warning { display: none; width: 1fr; height: 1fr; content-align: center middle; border: round $warning; }
    .too-small #dashboard { display: none; }
    .too-small #size-warning { display: block; }
    """
    BINDINGS = [
        Binding("s", "toggle_trace", show=False),
        Binding("q", "quit", show=False),
        Binding("f", "filters", show=False),
        Binding("c", "clear", show=False),
        Binding("g", "goto", show=False),
        Binding("enter", "details", show=False),
        Binding("left", "pan(-8)", show=False),
        Binding("right", "pan(8)", show=False),
        Binding("up", "navigate(-1)", show=False),
        Binding("down", "navigate(1)", show=False),
        Binding("pageup", "navigate_page(-1)", show=False),
        Binding("pagedown", "navigate_page(1)", show=False),
        Binding("home", "first", show=False),
        Binding("end", "follow_tail", show=False),
    ]

    def __init__(
        self,
        path: Path = Path("syslog.log"),
        *,
        input_path: Path | None = None,
        model: str | None = None,
        primary: str | None = None,
        failover: str | None = None,
        discover: bool = True,
        ata_url: str | None = None,
        update_secs: float | None = None,
        source: EventSource | None = None,
        preload_source: PreloadSource | None = None,
        receiver_factory: ReceiverFactory = create_receiver,
        status_loader: StatusLoader | None = None,
        capture_client_factory: Callable[[], CaptureClient] | None = None,
        destination_resolver: Callable[[str], str] = discover_syslog_destination,
        max_events: int | None = None,
        event_catalog: EventCatalog = EVENT_CATALOG,
    ) -> None:
        interval = positive_seconds(UPDATE_SECS if update_secs is None else update_secs)
        status_timeout = positive_seconds(PORT_STATUS_TIMEOUT_SECS)
        super().__init__()
        self.update_secs = interval
        self.port_status_timeout_secs = status_timeout
        self.path = path
        self.input_path = input_path
        self.preload_source = preload_source if preload_source is not None else self._read_input_hardware
        self.preloading = input_path is not None
        self.preloaded_events = 0
        self.source = source if source is not None else self._follow_hardware
        self._preload_generation = 0
        self._preload_active = False
        self._trace_generation = 0
        self.hardware = HardwareLayout(input_supplied=input_path is not None, override=model)
        self._hardware_error = ""
        self.receiver_factory = receiver_factory
        self.ata_url = ata_url or os.getenv("ATA_URL", DEFAULT_BASE_URL)
        self.ata_enabled = discover
        self.destination_resolver = destination_resolver
        self.discover = discover and model is None
        self._discovery_ready = asyncio.Event()
        self.status_loader = status_loader or self._read_port_status
        self.model_name = model
        self.ladder_model = LadderModel(
            primary=primary,
            failover=failover,
            ports=self.hardware.ports,
            max_events=max_events,
        )
        self.event_buffer = self.ladder_model.buffer
        self.projection = ProjectionCoordinator(
            self.event_buffer, replace=self._replace_projection,
            append=self._append_projection, status=self._update_status,
        )
        self._presented_topology = self.ladder_model.topology_generation
        self.horizontal_viewport = HorizontalViewport(PaneGeometry.for_window(80))
        self.tracing = False
        self.event_catalog = event_catalog
        self.confirmed_event_keys = event_catalog.keys
        self._trace_worker: Worker[None] | None = None
        self._preload_worker: Worker[None] | None = None
        self._discovery_worker: Worker[None] | None = None
        self._pending: list[RetainedEntry] = []
        self._shutting_down = False
        self._application_shutdown_task: asyncio.Task[None] | None = None
        self.capture = CaptureController(
            capture_client_factory or self._create_capture_client,
            enabled=discover, changed=self._capture_changed, notify=self._capture_notify,
            recording_changed=self._recording_changed,
        )
        self._sync_recording_ports()
        self.registration = RegistrationController(
            self._read_registration_status,
            lambda: self.hardware.registration_ports(self.ladder_model.ports),
            interval=interval, timeout=status_timeout, changed=self._registration_changed,
        )
        self.notice = "Press s to choose event types and confirm Start. End=Follow."
        if self.preloading:
            self.notice = f"Loading syslog input: {self.input_path}."
        self.hardware_notice = self.hardware.notice
        self.sip_details = SIPMessageDetails()
        self.fxs_details = FXSMessageDetails()
        self.start_configuration = StartConfiguration(event_catalog)
        self.filter_configuration = FilterConfiguration()
        self.quit_confirmation = QuitConfirm()
        self.capture_notice = CaptureNotice()

    def compose(self) -> ComposeResult:
        with DashboardPanel(id="dashboard"):
            yield DiagnosticControls(self.ladder_model, self.horizontal_viewport, self.capture)
            yield Static("", id="control-rule")
            yield RegistrationStatusRow(
                self.ladder_model, self.horizontal_viewport, self.registration,
            )
            yield Static("", id="registration-rule")
            yield EntityTitles(self.ladder_model, self.horizontal_viewport)
            yield Static("", id="title-rule")
            yield LadderView(self.ladder_model, self.horizontal_viewport, admit=self.append_events)
            yield Static("", id="body-rule")
            with Horizontal(id="menu"):
                yield Static("Stopped", id="trace-state")
                yield Static("│", id="menu-divider")
                for label, button_id in [
                    ("s=Start", "trace-toggle"),
                    ("q=Quit", "quit"),
                    ("f=Filter", "filters"),
                    ("c=Clear", "clear"),
                    ("g=Goto", "goto"),
                    ("Enter=Details", "details"),
                ]:
                    yield Button(label, id=button_id)
        yield Static("Resize terminal to at least 80 × 24.\nq = Quit", id="size-warning")
        yield self.capture_notice
        yield self.sip_details
        yield self.fxs_details
        yield self.start_configuration
        yield self.filter_configuration
        yield self.quit_confirmation

    def get_default_screen(self) -> Screen[None]:
        return DashboardScreen(id="_default")

    def _display(self, screen: Screen, renderable: RenderableType | None) -> None:
        notice = self.capture_notice
        bounds = notice.paint_bounds
        if (
            isinstance(renderable, ChopsUpdate) and bounds is not None
            and notice.is_mounted and screen is notice.screen
            and any(bounds.overlaps(Region(left, y, right - left, 1))
                    for y, left, right in renderable.spans)
        ):
            renderable = clip_notice_update(renderable)
        super()._display(screen, renderable)

    @property
    def ladder(self) -> LadderView:
        return self.query_one(LadderView)

    @property
    def dashboard_active(self) -> bool:
        return not isinstance(self.screen, ModalScreen) and self.active_overlay is None

    @property
    def active_overlay(
        self,
    ) -> QuitConfirm | FilterConfiguration | StartConfiguration | SIPMessageDetails | FXSMessageDetails | None:
        return next(
            (overlay for overlay in (
                self.quit_confirmation, self.filter_configuration,
                self.start_configuration, self.sip_details, self.fxs_details,
            ) if overlay.is_open),
            None,
        )

    async def on_event(self, event: events.Event) -> None:
        # An in-place overlay doesn't get ModalScreen's input isolation. Gate
        # raw input before App dispatches priority keys or hit-tests the mouse.
        overlay = self.active_overlay
        if (
            isinstance(event, (events.InputEvent, events.Paste))
            and not event.is_forwarded
            and overlay is not None
            and self.screen is overlay.screen
        ):
            if isinstance(event, events.Key):
                await overlay.handle_key(event)
                return
            if isinstance(event, events.Paste) and isinstance(overlay, FilterConfiguration):
                overlay.handle_paste(event)
                return
            if isinstance(event, events.MouseEvent):
                captured = self.mouse_captured
                overlay_drag = (
                    isinstance(event, (events.MouseMove, events.MouseUp))
                    and captured is not None
                    and overlay in captured.ancestors_with_self
                )
                if event.screen_offset not in overlay.region and not overlay_drag:
                    event.stop()
                    event.prevent_default()
                    return
            else:
                event.stop()
                event.prevent_default()
                return
        await super().on_event(event)

    async def on_mount(self) -> None:
        dashboard = self.query_one("#dashboard")
        dashboard.border_title = "traceGRAND · SIP / analog ladder"
        self._resize_content()
        self._update_status()
        self.ladder.focus()
        self.set_interval(1 / 30, self.flush_events)
        if self.preloading:
            self._preload_worker = self.run_worker(self._preload_input(), name="preload")
        if self.discover:
            self._discovery_worker = self.run_worker(self._discover_hardware(), name="hardware")
        else:
            self._discovery_ready.set()
            self.capture.start()

    def _create_capture_client(self) -> ATAClient:
        return ATAClient(
            base_url=self.ata_url,
            username=os.getenv("ATA_USERNAME", DEFAULT_USERNAME),
            password=os.getenv("ATA_PASSWORD", DEFAULT_PASSWORD),
            timeout=3.0,
        )

    def _capture_changed(self, snapshot: CaptureSnapshot) -> None:
        if self.is_running and not self._shutting_down and self.query(DiagnosticControls):
            if self.query_one(DiagnosticControls).apply_capture() and self.query(LadderView):
                self.ladder.focus(scroll_visible=False)

    def _capture_notify(self, text: str, severity: Severity) -> None:
        if self.is_running and not self._shutting_down and not self._disable_notifications:
            self.capture_notice.show(text, severity)

    def _recording_changed(self, snapshot: RecordingSnapshot) -> None:
        if self.is_running and not self._shutting_down and self.query(DiagnosticControls):
            if self.query_one(DiagnosticControls).apply_recording() and self.query(LadderView):
                self.ladder.focus(scroll_visible=False)

    def _registration_changed(self, snapshot: RegistrationSnapshot) -> None:
        if self.is_running and not self._shutting_down and self.query(RegistrationStatusRow):
            self.query_one(RegistrationStatusRow).apply_snapshot()

    @on(DiagnosticControls.CaptureRequested)
    def capture_requested(self, message: DiagnosticControls.CaptureRequested) -> None:
        message.stop()
        if self.dashboard_active and not self._shutting_down:
            self.capture.request(message.action)

    @on(DiagnosticControls.RecordingRequested)
    def recording_requested(self, message: DiagnosticControls.RecordingRequested) -> None:
        message.stop()
        if self.dashboard_active and not self._shutting_down:
            self.capture.request_recording(message.action, message.port)

    def on_resize(self, event: Resize) -> None:
        self.set_class(event.size.width < 80 or event.size.height < 24, "too-small")
        if self.is_mounted and not self._shutting_down:
            self._resize_content()
            self.call_after_refresh(self._follow_after_resize)

    def _follow_after_resize(self) -> None:
        if self.query(LadderView) and self.ladder.follow_tail:
            self.ladder.action_follow()

    def _resize_content(self) -> None:
        if self._shutting_down or not self.is_running or not self.query(LadderView):
            return
        self.ladder.configure_viewport(PaneGeometry.for_window(max(80, self.size.width)))
        self.query_one(DiagnosticControls).apply_viewport()
        self.query_one(EntityTitles).refresh()
        self.query_one(RegistrationStatusRow).refresh()
        self.ladder.refresh()
        for rule in ("control-rule", "registration-rule", "title-rule", "body-rule"):
            self.query_one(f"#{rule}", Static).update("─" * max(0, self.size.width - 2))

    def _update_status(self) -> None:
        if not self.is_running or not self.query("#trace-state") or self._shutting_down:
            return
        state = "Loading" if self.preloading else "Running" if self.tracing else "Stopped"
        status = self.query_one("#trace-state", Static)
        if status.content != state:
            status.update(state, layout=False)
        status.set_class(self.tracing, "running")
        toggle = self.query_one("#trace-toggle", Button)
        toggle.label = "s=Stop" if self.tracing else "s=Start"
        toggle.disabled = self.preloading
        mode = "Follow" if self.ladder.follow_tail else "Review · End=Follow"
        visible, retained = len(self.ladder_model.events), len(self.event_buffer)
        counts = (
            f"{visible} visible/{retained} retained"
            if self.projection.settings.source else f"{retained} events"
        )
        capacity = ""
        if self.event_buffer.full:
            capacity = f" · buffer FULL ({'logging' if self.tracing else 'stopped'})"
        pending = " · eval pending" if self.projection.error else ""
        status.tooltip = Text(
            f"{self.notice} Display evaluation pending; edit Filter to recover. {self.projection.error}"
            if self.projection.error else self.notice
        )
        paths = f"{self.input_path} → {self.path}" if self.input_path is not None else str(self.path)
        loading = "Loading · " if self.preloading else ""
        self.query_one("#dashboard", DashboardPanel).update_subtitle(
            f"{loading}{counts}{capacity}{pending} · {mode} · {self.hardware_notice} · {paths}"
        )

    async def _read_port_status(self) -> PortStatusSnapshot:
        async with ATAClient(
            base_url=self.ata_url,
            username=os.getenv("ATA_USERNAME", DEFAULT_USERNAME),
            password=os.getenv("ATA_PASSWORD", DEFAULT_PASSWORD),
            timeout=3.0,
        ) as client:
            return await client.port_status()

    def _sync_hardware(self) -> None:
        """Publish material topology changes through the existing viewport path."""
        changed = self.ladder_model.apply_hardware(self.hardware.ports)
        self._sync_recording_ports()
        notice = self.hardware.notice
        if self._hardware_error:
            notice += " | " + self._hardware_error
        notice_changed = notice != self.hardware_notice
        self.hardware_notice = notice
        if changed:
            self.flush_events()
        if notice_changed:
            self._update_status()

    def _sync_recording_ports(self) -> None:
        ports = self.hardware.recording_ports(self.ladder_model.ports)
        self.capture.recording.set_ports(tuple(int(key.removeprefix("PORT")) for key in ports))

    def _input_header(self, generation: int, header: CaptureHeader) -> None:
        if (
            self._preload_active and generation == self._preload_generation
            and not self._shutting_down and self.hardware.observe_capture(header.device)
        ):
            self._sync_hardware()

    def _live_header(self, generation: int, header: CaptureHeader) -> None:
        if (
            generation == self._trace_generation and not self._shutting_down
            and self.hardware.observe_live(header.device)
        ):
            self._sync_hardware()

    def _read_input_hardware(
        self, path: Path, *, modules: tuple[EventModuleFactory, ...],
    ) -> AsyncGenerator[TraceEvent, None]:
        generation = self._preload_generation
        return read_capture(
            path, modules=modules,
            on_header=lambda header: self._input_header(generation, header),
        )

    async def _follow_hardware(
        self, path: Path, ready: asyncio.Event, *, modules: tuple[EventModuleFactory, ...],
    ) -> AsyncGenerator[TraceEvent, None]:
        generation = self._trace_generation
        async with aclosing(follow_capture(
            path, ready, modules=modules,
            on_header=lambda header: self._live_header(generation, header),
        )) as stream:
            async for event in stream:
                yield event

    async def _read_registration_status(self, timeout: float) -> PortStatusSnapshot | None:
        """Reuse existing serialized reads; model evidence is not registration data."""
        generation = self._trace_generation
        snapshot = await self.capture.read_port_status(timeout)
        if (
            snapshot is not None and generation == self._trace_generation
            and self.hardware.live_ready and self.registration.active and not self._shutting_down
        ):
            self._hardware_error = ""
            changed = self.hardware.observe_connected(snapshot.model)
            if changed or self.hardware_notice != self.hardware.notice:
                self._sync_hardware()
        return snapshot

    def _end_hardware_trace(self, generation: int | None = None) -> None:
        if generation is None or generation == self._trace_generation:
            self._trace_generation += 1
            self.hardware.stop_live()
            self._sync_hardware()

    async def _discover_hardware(self) -> None:
        try:
            await self._load_hardware()
        finally:
            self._discovery_ready.set()
            self.capture.start()

    async def _load_hardware(self) -> None:
        try:
            snapshot = await self.status_loader()
        except ATAError:
            if self._shutting_down:
                return
            self._hardware_error = "ATA discovery unavailable; use --no-discovery offline"
            self.notify(self._hardware_error, severity="warning")
        else:
            if self._shutting_down:
                return
            self.model_name = snapshot.model
            self._hardware_error = ""
            self.hardware.observe_connected(snapshot.model)
        self._sync_hardware()

    async def _configure_syslog(self) -> None:
        await self._discovery_ready.wait()
        if self._shutting_down:
            raise asyncio.CancelledError
        try:
            destination = await local_io(lambda: self.destination_resolver(self.ata_url))
        except OSError:
            raise TraceSetupError(
                "Cannot determine this PC's ATA-facing IPv4 address. Check --ata-url and the IPv4 route."
            ) from None
        if self._shutting_down:
            raise asyncio.CancelledError
        try:
            await self.capture.enable_syslog(destination)
        except (ATAError, OSError):
            raise TraceSetupError(
                "ATA syslog setup failed. Check the ATA connection and credentials; "
                "use --no-discovery for local-only tracing."
            ) from None

    async def _consume_events(
        self, ready: asyncio.Event, modules: tuple[EventModuleFactory, ...],
    ) -> None:
        async with aclosing(self.source(self.path, ready, modules=modules)) as stream:
            count = 0
            async for event in stream:
                if isinstance(event, (FXSEvent, SIPEvent)):
                    self.admit_event(event)
                count += 1
                if count % 128 == 0:
                    await asyncio.sleep(0)

    async def _preload_input(self) -> None:
        assert self.input_path is not None
        self._preload_generation += 1
        self._preload_active = True
        try:
            modules = self.event_catalog.resolve(self.event_catalog.keys)
            async with aclosing(self.preload_source(self.input_path, modules=modules)) as stream:
                async for event in stream:
                    if isinstance(event, (FXSEvent, SIPEvent)):
                        self.admit_event(event)
                        self.preloaded_events += 1
                    if self.preloaded_events % 128 == 0:
                        await asyncio.sleep(0)
            self.notice = (
                f"Loaded {self.preloaded_events} input events. "
                "Press s to choose live event types and Start; input stays read-only."
            )
        except (OSError, UnicodeError) as error:
            self.notice = f"Cannot preload input {self.input_path}: {error}. Input left unchanged."
            if not self._shutting_down:
                self.notify(self.notice, severity="error")
        finally:
            self._preload_active = False
            self._preload_generation += 1
            self.preloading = False
            if not self._shutting_down:
                self.flush_events()
                self._update_status()

    async def _trace_session(self, modules: tuple[EventModuleFactory, ...]) -> None:
        """Arm the follower before UDP input, and always flush before teardown."""
        self._trace_generation += 1
        generation = self._trace_generation
        self.hardware.begin_live()
        receiver: TraceReceiver | None = None
        reader: asyncio.Task[None] | None = None
        monitor: asyncio.Task[None] | None = None
        ready_waiter: asyncio.Task[bool] | None = None
        setup: asyncio.Task[None] | None = None
        try:
            await local_io(lambda: validate_live_output(self.input_path, self.path))
            receiver = self.receiver_factory(self.path)
            await local_io(lambda: self.path.parent.mkdir(parents=True, exist_ok=True))
            await local_io(lambda: self.path.touch(exist_ok=True))
            ready = asyncio.Event()
            reader = asyncio.create_task(self._consume_events(ready, modules))
            ready_waiter = asyncio.create_task(ready.wait())
            done, _ = await asyncio.wait(
                (reader, ready_waiter), return_when=asyncio.FIRST_COMPLETED
            )
            if reader in done:
                await reader
                raise TraceSetupError("Event follower ended before it became ready.")
            await receiver.start()
            monitor = asyncio.create_task(receiver.wait_closed())
            if self.ata_enabled:
                self.notice = "Local receiver ready; waiting for ATA syslog setup."
                self._update_status()
                setup = asyncio.create_task(self._configure_syslog(), name="ata-syslog-setup")
                done, _ = await asyncio.wait(
                    (reader, monitor, setup), return_when=asyncio.FIRST_COMPLETED,
                )
                for task in done:
                    await task
                if reader in done or monitor in done:
                    raise TraceSetupError("Local acquisition ended during ATA syslog setup.")
            self.hardware.activate_live()
            self._sync_hardware()
            self.notice = "Receiving UDP 514 and following parsed events."
            self._update_status()
            self.registration.start(trace_ready=True, ata_enabled=self.ata_enabled)
            done, _ = await asyncio.wait((reader, monitor), return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                await task
        except TraceSetupError as error:
            self.notice = str(error)
            self.notify(self.notice, severity="error")
        except PermissionError:
            self.notice = "Permission denied: check capture-file access and UDP 514 privileges."
            self.notify(self.notice, severity="error")
        except SyslogReceiverError as error:
            self.notice = f"Trace stopped: {error}."
            self.notify(self.notice, severity="error", markup=False)
        except OSError as error:
            self.notice = f"Trace stopped: {error}. Check UDP 514 and the capture path."
            self.notify(self.notice, severity="error", markup=False)
        finally:
            self._end_hardware_trace(generation)
            async def finish_session() -> None:
                try:
                    await self.registration.stop()
                finally:
                    if setup is not None:
                        if not setup.done():
                            setup.cancel()
                        await asyncio.gather(setup, return_exceptions=True)
                    try:
                        if receiver is not None:
                            await receiver.stop()
                    finally:
                        tasks = [task for task in (reader, monitor, ready_waiter) if task is not None]
                        for task in tasks:
                            task.cancel()
                        awaitables: list[Awaitable[object]] = list(tasks)
                        await asyncio.gather(*awaitables, return_exceptions=True)

            # Stop may arrive after a terminal error has already entered this
            # finally block. Do not let it abandon the reader or producer.
            try:
                await syslog_receiver._settle_capture_task(
                    asyncio.create_task(finish_session(), name="trace-cleanup"),
                )
            finally:
                self.tracing = False
                if not self._shutting_down:
                    self.flush_events()
                    self._update_status()

    def admit_event(self, event: LadderEvent) -> RetainedEntry | None:
        """The one source/seeding gate, before pending work or metadata overflow."""
        entry = self.ladder_model.admit(event)
        if entry is not None:
            self._pending.append(entry)
        return entry

    def append_events(self, events: Iterable[LadderEvent]) -> None:
        """Application/test seeding uses exactly the live admission path."""
        for event in events:
            self.admit_event(event)
        self.flush_events()

    def _append_projection(self, entries: tuple[RetainedEntry, ...]) -> None:
        if self.is_running and not self._shutting_down and self.query(LadderView):
            self.ladder.append_entries(entries)

    def _replace_projection(self, entries: tuple[RetainedEntry, ...]) -> None:
        if self.is_running and not self._shutting_down and self.query(LadderView):
            self.ladder.replace_entries(entries)

    def flush_events(self) -> None:
        if self.is_running and not self._shutting_down and self.query(LadderView):
            pending = bool(self._pending)
            self._pending.clear()
            self.projection.kick()
            topology = self._presented_topology != self.ladder_model.topology_generation
            if topology:
                self._presented_topology = self.ladder_model.topology_generation
                self.ladder.post_message(LadderView.Changed(topology=True))
            if pending or topology:
                self._update_status()

    async def stop_trace(self) -> None:
        self._end_hardware_trace()
        self.registration.begin_stop()
        worker, self._trace_worker = self._trace_worker, None
        if worker is not None:
            if not worker.is_cancelled:
                worker.cancel()
            try:
                await worker.wait()
            except WorkerCancelled:
                pass
        await self.registration.stop()
        self.tracing = False

    async def _stop_discovery(self) -> None:
        worker, self._discovery_worker = self._discovery_worker, None
        if worker is not None:
            if not worker.is_cancelled:
                worker.cancel()
            try:
                await worker.wait()
            except WorkerCancelled:
                pass

    async def _stop_preload(self) -> None:
        self._preload_active = False
        self._preload_generation += 1
        worker, self._preload_worker = self._preload_worker, None
        if worker is not None:
            if not worker.is_finished and not worker.is_cancelled:
                worker.cancel()
            try:
                await worker.wait()
            except WorkerCancelled:
                pass

    async def action_toggle_trace(self) -> None:
        if not self.dashboard_active or self.preloading or self._shutting_down:
            return
        if self.tracing:
            await self.stop_trace()
            self.notice = "Receiver stopped and accepted datagrams flushed; follower stopped."
        else:
            self.start_configuration.open(self.confirmed_event_keys, self.query_one("#dashboard"))
            return
        self.ladder.focus()
        self._update_status()

    @on(StartConfiguration.Submitted)
    def _start_confirmed(self, message: StartConfiguration.Submitted) -> None:
        message.stop()
        configuration = self.start_configuration
        if (
            self._shutting_down or self.tracing or self.preloading or not configuration.is_open
            or message.generation != configuration.generation or not configuration.supported
        ):
            return
        keys = frozenset(message.keys)
        try:
            modules = self.event_catalog.resolve(keys)
        except ValueError:
            return
        # Confirmation is the commit point, even when acquisition later fails.
        # Freeze the tuple into the worker; never read a mutable draft from it.
        self.confirmed_event_keys = keys
        configuration.close()
        self.tracing = True
        self.notice = "Waiting for new parsed events."
        self.ladder.action_follow()
        self._trace_worker = self.run_worker(self._trace_session(modules), name="trace")
        self.ladder.focus()
        self._update_status()

    @on(StartConfiguration.Closed)
    def _configuration_closed(self, message: StartConfiguration.Closed) -> None:
        message.stop()
        if not self._shutting_down and not self.start_configuration.is_open and self.query(LadderView):
            self.ladder.focus(scroll_visible=False)

    @on(LadderView.Changed)
    async def ladder_changed(self, message: LadderView.Changed) -> None:
        if self._shutting_down or not self.is_running or not self.query(LadderView):
            return
        if message.topology:
            await self.query_one(DiagnosticControls).recompose()
            if self._shutting_down or not self.is_running or not self.query(LadderView):
                return
        self._resize_content()
        self._update_status()

    @on(DiagnosticControls.RevealEntity)
    def reveal_entity(self, message: DiagnosticControls.RevealEntity) -> None:
        slot = self.ladder_model.slots.get(message.key)
        if slot is not None and self.horizontal_viewport.reveal_entity(*slot):
            self._resize_content()

    @on(Button.Pressed, "#menu Button")
    async def menu_pressed(self, message: Button.Pressed) -> None:
        actions = {
            "trace-toggle": self.action_toggle_trace,
            "quit": self.action_quit,
        }
        if message.button.id in actions:
            await actions[message.button.id]()
        else:
            action = {
                "filters": self.action_filters,
                "clear": self.action_clear,
                "goto": self.action_goto,
                "details": self.action_details,
            }.get(message.button.id or "")
            if action is not None:
                action()

    def action_clear(self) -> None:
        if self.dashboard_active:
            self._pending.clear()
            self.projection.clear()
            self.ladder.clear_events(retained=False)
            self.notice = "Cleared event buffer; filter and capture unchanged."
            self.flush_events()
            self._update_status()
            self.ladder.focus()

    def action_filters(self) -> None:
        if self.dashboard_active:
            self.filter_configuration.open(self.projection.settings.source, self.projection.error)

    @on(FilterConfiguration.Submitted)
    def _filter_submitted(self, message: FilterConfiguration.Submitted) -> None:
        message.stop()
        configuration = self.filter_configuration
        if (
            self._shutting_down or not configuration.is_open or not configuration.supported
            or message.generation != configuration.generation
        ):
            return
        try:
            settings = parse_filter(message.text)
        except FilterError as error:
            configuration.show_error(str(error))
            return
        task = self.projection.submit(settings)

        def completed(result: asyncio.Task[bool]) -> None:
            if (
                result.cancelled() or self._shutting_down or not configuration.is_open
                or not self.is_running
                or message.generation != configuration.generation
            ):
                return
            if result.result():
                configuration.close()
            else:
                configuration.show_error(self.projection.candidate_error)

        task.add_done_callback(completed)

    @on(FilterConfiguration.Edited)
    def _filter_edited(self, message: FilterConfiguration.Edited) -> None:
        message.stop()
        if self.filter_configuration.is_open and message.generation == self.filter_configuration.generation:
            self.projection.cancel_candidate()

    @on(FilterConfiguration.Closed)
    def _filter_closed(self, message: FilterConfiguration.Closed) -> None:
        message.stop()
        if not self._shutting_down and not self.filter_configuration.is_open:
            self.projection.cancel_candidate()
            if self.query(LadderView):
                self.ladder.focus(scroll_visible=False)

    def action_goto(self) -> None:
        if self.dashboard_active:
            self.push_screen(GotoDialog(), self._goto_selected)

    def _goto_selected(self, prefix: str | None) -> None:
        if prefix is not None:
            for index, event in enumerate(self.ladder_model.events):
                if clock(event).startswith(prefix):
                    self.ladder.select_row(index)
                    self.ladder.focus()
                    break
            else:
                self.notify("No visible event matches that timestamp.", severity="warning")

    def action_details(self) -> None:
        if self.dashboard_active:
            event = self.ladder.selected_event
            if event is None:
                self.notify("Select an event first.")
            elif isinstance(event, SIPEvent):
                self.sip_details.open(event, self.query_one("#dashboard"), self.ladder)
            elif isinstance(event, FXSEvent):
                self.fxs_details.open(event, self.query_one("#dashboard"), self.ladder)
            else:
                self.push_screen(DetailsPlaceholder())

    @on(SIPMessageDetails.Closed)
    @on(FXSMessageDetails.Closed)
    def _details_closed(self, message: SIPMessageDetails.Closed | FXSMessageDetails.Closed) -> None:
        message.stop()
        if not self._shutting_down and self.active_overlay is None and self.query(LadderView):
            self.ladder.focus(scroll_visible=False)

    async def action_quit(self) -> None:
        if self.dashboard_active:
            self.quit_confirmation.open()

    @on(QuitConfirm.Answered)
    async def _quit_answered(self, message: QuitConfirm.Answered) -> None:
        message.stop()
        if self._shutting_down or self.quit_confirmation.shutting_down:
            return
        if message.confirmed:
            self.quit_confirmation.show_shutdown()
            # Let the app keep processing paint/resize events during cleanup.
            self.run_worker(self._quit_confirmed(True), name="confirmed-shutdown")
        elif self.dashboard_active and self.query(LadderView):
            self.ladder.focus(scroll_visible=False)

    async def _quit_confirmed(self, confirmed: bool | None) -> None:
        if confirmed:
            self.quit_confirmation.show_shutdown()
            await self._shutdown_application()
            self.exit()

    async def on_unmount(self) -> None:
        await self._shutdown_application()

    async def _shutdown_application(self) -> None:
        """Once-owned graceful exit; ordinary trace Stop never enters this path."""
        if self._application_shutdown_task is None:
            self._shutting_down = True
            self.capture_notice.close()
            self.capture.begin_close()
            self._application_shutdown_task = asyncio.create_task(
                self._finish_shutdown(), name="tracegrand-shutdown",
            )
        await syslog_receiver._settle_capture_task(self._application_shutdown_task)

    async def _finish_shutdown(self) -> None:
        # Preserve the first local failure, but still settle every other owner.
        # Catching cancellation here delays propagation, rather than discarding it.
        failure: BaseException | None = None
        if self.quit_confirmation.shutting_down and self.quit_confirmation.is_mounted and self.is_running:
            try:
                # Paint even for fast cleanup, without making a closing renderer
                # an unbounded prerequisite for releasing device/local resources.
                async with asyncio.timeout(0.25):
                    await self.quit_confirmation.wait_for_refresh()
            except TimeoutError:
                pass
            except BaseException as error:
                failure = error
        for operation in (
            self.stop_trace, self._stop_preload, self._stop_discovery, self.capture.close,
        ):
            try:
                await operation()
            except BaseException as error:
                if failure is None:
                    failure = error
        try:
            await self.capture.shutdown_cleanup()
        except Exception:
            # Optional remote exit work must never change the app's exit outcome.
            pass
        except asyncio.CancelledError as error:
            if failure is None:
                failure = error
        finally:
            try:
                await self.projection.close()
            except BaseException as error:
                if failure is None:
                    failure = error
        if failure is not None:
            raise failure

    def action_pan(self, amount: int) -> None:
        if self.dashboard_active:
            if self.horizontal_viewport.pan(amount):
                self._resize_content()

    def on_mouse_scroll_left(self, event: events.MouseScrollLeft) -> None:
        if self.dashboard_active:
            self.action_pan(-8)
            event.stop()

    def on_mouse_scroll_right(self, event: events.MouseScrollRight) -> None:
        if self.dashboard_active:
            self.action_pan(8)
            event.stop()

    def on_mouse_scroll_up(self, event: events.MouseScrollUp) -> None:
        if self.dashboard_active and (event.ctrl or event.shift):
            self.action_pan(-8)
            event.stop()

    def on_mouse_scroll_down(self, event: events.MouseScrollDown) -> None:
        if self.dashboard_active and (event.ctrl or event.shift):
            self.action_pan(8)
            event.stop()

    def action_navigate(self, amount: int) -> None:
        if self.dashboard_active:
            self.ladder.focus()
            self.ladder.action_move(amount)

    def action_navigate_page(self, amount: int) -> None:
        if self.dashboard_active:
            self.ladder.focus()
            self.ladder.action_page(amount)

    def action_first(self) -> None:
        if self.dashboard_active:
            self.ladder.focus()
            self.ladder.action_first()

    def action_follow_tail(self) -> None:
        if self.dashboard_active:
            self.ladder.focus()
            self.ladder.action_follow()
