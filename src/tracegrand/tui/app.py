"""Textual dashboard and lifecycle for the file-backed event ladder."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable
from contextlib import aclosing
import os
from pathlib import Path
import re
from typing import Protocol, Self

from textual import events, on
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
from ..event_modules import EventModuleFactory
from .. import syslog_receiver
from ..syslog_receiver import SyslogReceiver, SyslogReceiverError
from ..syslog_file import iter_syslog_events
from .ladder import EntityTitles, LadderEvent, LadderModel, LadderView, clock, port_labels
from .details import SIPMessageDetails
from .quit import QuitConfirm
from .start import StartConfiguration
from .buffer import RetainedEntry
from .filter_worker import ProjectionCoordinator
from .filter import FilterConfiguration
from .filtering import FilterError, parse_filter
from .viewport import HorizontalViewport, PaneGeometry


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


ReceiverFactory = Callable[[Path], TraceReceiver]
StatusLoader = Callable[[], Awaitable[PortStatusSnapshot]]
_TIME_PREFIX = re.compile(
    r"(?:[01][0-9]|2[0-3])"
    r"(?::[0-5][0-9](?::[0-5][0-9](?:\.[0-9]{1,3})?)?)?\Z"
)


async def follow_capture(
    path: Path, ready: asyncio.Event, *, modules: tuple[EventModuleFactory, ...],
) -> AsyncGenerator[TraceEvent, None]:
    """Signal the initial file boundary before allowing UDP persistence to start."""
    async with aclosing(iter_syslog_events(
        path, follow=True, ready=ready, modules=modules,
    )) as stream:
        async for event in stream:
            yield event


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
    """Placeholder buttons, aligned with the same entity widths as the ladder."""

    DEFAULT_CSS = """
    DiagnosticControls { height: 2; }
    DiagnosticControls .diagnostic-cell { height: 2; }
    DiagnosticControls #control-world { height: 2; }
    DiagnosticControls Static { height: 1; content-align: center middle; }
    DiagnosticControls Button { width: 1fr; min-width: 6; height: 1; margin: 0; padding: 0 1; }
    """

    class RevealEntity(Message):
        def __init__(self, key: str) -> None:
            super().__init__()
            self.key = key

    def __init__(self, model: LadderModel, viewport: HorizontalViewport) -> None:
        super().__init__(id="diagnostics")
        self.model = model
        self.viewport = viewport
        self.preview_states: dict[str, bool] = {}
        self._button_entities: dict[str, str] = {}

    def compose(self) -> ComposeResult:
        spacer = Static("", id="control-spacer")
        spacer.styles.width = self.viewport.header_start
        yield spacer
        tiles = []
        self._button_entities.clear()
        slots = self.model.slots
        previous_end = 0
        for index, entity in enumerate(self.model.entities):
            children = []
            if index == 0:
                children = [
                    Static("Packet capture"),
                    Button(
                        "Stop" if self.preview_states.get("pcap-toggle") else "Start",
                        variant="primary",
                        id="pcap-toggle",
                        compact=True,
                    ),
                ]
            elif entity.kind == "ata":
                children = [
                    Static("PCAP file"),
                    Button("Download", variant="primary", id="pcap-download", compact=True),
                ]
            elif entity.kind == "analog":
                button_id = f"record-{entity.key}"
                children = [
                    Static("Recording"),
                    Button(
                        "Stop" if self.preview_states.get(button_id) else "Start",
                        variant="primary",
                        id=button_id,
                        compact=True,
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
    def preview(self, event: Button.Pressed) -> None:
        event.stop()
        button_id = event.button.id or ""
        if button_id != "pcap-download":
            running = not self.preview_states.get(button_id, False)
            self.preview_states[button_id] = running
            event.button.label = "Stop" if running else "Start"
        self.notify("Placeholder only — no capture, recording, or download request was sent.")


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
    """A dashboard that owns its UDP receiver and file follower as one session."""

    TITLE = "traceGRAND"
    CSS = """
    $trace-stopped-text: white;
    $trace-running-text: black;

    Screen { background: $background; color: $foreground; }
    DashboardScreen { layers: base sip-details trace-start trace-filter trace-quit; }
    #dashboard { height: 1fr; border: round $primary; }
    #control-rule, #title-rule, #body-rule { height: 1; color: $primary; }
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
        model: str | None = None,
        primary: str | None = None,
        failover: str | None = None,
        discover: bool = True,
        ata_url: str | None = None,
        source: EventSource = follow_capture,
        receiver_factory: ReceiverFactory = create_receiver,
        status_loader: StatusLoader | None = None,
        max_events: int | None = None,
        event_catalog: EventCatalog = EVENT_CATALOG,
    ) -> None:
        super().__init__()
        self.path = path
        self.source = source
        self.receiver_factory = receiver_factory
        self.ata_url = ata_url or os.getenv("ATA_URL", DEFAULT_BASE_URL)
        self.discover = discover and model is None
        self.status_loader = status_loader or self._read_port_status
        self.model_name = model
        self.ladder_model = LadderModel(
            primary=primary,
            failover=failover,
            ports=port_labels(PortStatusSnapshot(model, {})) if model else {},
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
        self._discovery_worker: Worker[None] | None = None
        self._pending: list[RetainedEntry] = []
        self._shutting_down = False
        self.notice = "Press s to choose event types and confirm Start. End=Follow."
        self.hardware_notice = model or "Hardware unknown"
        if model is not None and not self.ladder_model.ports:
            self.hardware_notice += " · analog types unknown"
        self.sip_details = SIPMessageDetails()
        self.start_configuration = StartConfiguration(event_catalog)
        self.filter_configuration = FilterConfiguration()
        self.quit_confirmation = QuitConfirm()

    def compose(self) -> ComposeResult:
        with DashboardPanel(id="dashboard"):
            yield DiagnosticControls(self.ladder_model, self.horizontal_viewport)
            yield Static("", id="control-rule")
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
        yield self.sip_details
        yield self.start_configuration
        yield self.filter_configuration
        yield self.quit_confirmation

    def get_default_screen(self) -> Screen[None]:
        return DashboardScreen(id="_default")

    @property
    def ladder(self) -> LadderView:
        return self.query_one(LadderView)

    @property
    def dashboard_active(self) -> bool:
        return not isinstance(self.screen, ModalScreen) and self.active_overlay is None

    @property
    def active_overlay(
        self,
    ) -> QuitConfirm | FilterConfiguration | StartConfiguration | SIPMessageDetails | None:
        return next(
            (overlay for overlay in (
                self.quit_confirmation, self.filter_configuration,
                self.start_configuration, self.sip_details,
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
        if self.discover:
            self._discovery_worker = self.run_worker(self._discover_hardware(), name="hardware")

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
        self.ladder.refresh()
        for rule in ("control-rule", "title-rule", "body-rule"):
            self.query_one(f"#{rule}", Static).update("─" * max(0, self.size.width - 2))

    def _update_status(self) -> None:
        if not self.is_running or not self.query("#trace-state") or self._shutting_down:
            return
        state = "Running" if self.tracing else "Stopped"
        status = self.query_one("#trace-state", Static)
        if status.content != state:
            status.update(state, layout=False)
        status.set_class(self.tracing, "running")
        self.query_one("#trace-toggle", Button).label = "s=Stop" if self.tracing else "s=Start"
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
        status.tooltip = (
            f"{self.notice} Display evaluation pending; edit Filter to recover. {self.projection.error}"
            if self.projection.error else self.notice
        )
        self.query_one("#dashboard", DashboardPanel).update_subtitle(
            f"{counts}{capacity}{pending} · {mode} · {self.hardware_notice} · {self.path}"
        )

    async def _read_port_status(self) -> PortStatusSnapshot:
        async with ATAClient(
            base_url=self.ata_url,
            username=os.getenv("ATA_USERNAME", DEFAULT_USERNAME),
            password=os.getenv("ATA_PASSWORD", DEFAULT_PASSWORD),
            timeout=3.0,
        ) as client:
            return await client.port_status()

    async def _discover_hardware(self) -> None:
        try:
            snapshot = await self.status_loader()
        except ATAError:
            self.hardware_notice = "ATA discovery unavailable; use --model offline"
            self.notify(self.hardware_notice, severity="warning")
        else:
            self.model_name = snapshot.model
            labels = port_labels(snapshot)
            self.ladder_model.ports.update(labels)
            self.hardware_notice = snapshot.model or "Unknown model"
            if not labels:
                self.hardware_notice += " · analog types unknown"
            if self.query(DiagnosticControls):
                await self.query_one(DiagnosticControls).recompose()
            self._resize_content()
        self._update_status()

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

    async def _trace_session(self, modules: tuple[EventModuleFactory, ...]) -> None:
        """Arm the follower before UDP input, and always flush before teardown."""
        receiver: TraceReceiver | None = None
        reader: asyncio.Task[None] | None = None
        monitor: asyncio.Task[None] | None = None
        ready_waiter: asyncio.Task[bool] | None = None
        try:
            receiver = self.receiver_factory(self.path)
            await asyncio.to_thread(self.path.parent.mkdir, parents=True, exist_ok=True)
            await asyncio.to_thread(self.path.touch, exist_ok=True)
            ready = asyncio.Event()
            reader = asyncio.create_task(self._consume_events(ready, modules))
            ready_waiter = asyncio.create_task(ready.wait())
            done, _ = await asyncio.wait(
                (reader, ready_waiter), return_when=asyncio.FIRST_COMPLETED
            )
            if reader in done:
                await reader
                raise RuntimeError("event follower ended before it became ready")
            await receiver.start()
            self.notice = "Receiving UDP 514 and following parsed events."
            self._update_status()
            monitor = asyncio.create_task(receiver.wait_closed())
            done, _ = await asyncio.wait((reader, monitor), return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                await task
        except PermissionError:
            self.notice = "Permission denied: check capture-file access and UDP 514 privileges."
            self.notify(self.notice, severity="error")
        except (OSError, SyslogReceiverError) as error:
            self.notice = f"Trace stopped: {error}. Check UDP 514 and the capture path."
            self.notify(self.notice, severity="error")
        finally:
            try:
                if receiver is not None:
                    await receiver.stop()
            finally:
                tasks = [task for task in (reader, monitor, ready_waiter) if task is not None]
                for task in tasks:
                    task.cancel()
                awaitables: list[Awaitable[object]] = list(tasks)
                await asyncio.gather(*awaitables, return_exceptions=True)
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
        worker, self._trace_worker = self._trace_worker, None
        if worker is not None:
            if not worker.is_cancelled:
                worker.cancel()
            try:
                await worker.wait()
            except WorkerCancelled:
                pass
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

    async def action_toggle_trace(self) -> None:
        if not self.dashboard_active:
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
            self._shutting_down or self.tracing or not configuration.is_open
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
            else:
                self.push_screen(DetailsPlaceholder())

    @on(SIPMessageDetails.Closed)
    def _details_closed(self, message: SIPMessageDetails.Closed) -> None:
        message.stop()
        if not self._shutting_down and not self.sip_details.is_open and self.query(LadderView):
            self.ladder.focus(scroll_visible=False)

    async def action_quit(self) -> None:
        if self.dashboard_active:
            self.quit_confirmation.open()

    @on(QuitConfirm.Answered)
    async def _quit_answered(self, message: QuitConfirm.Answered) -> None:
        message.stop()
        if self._shutting_down:
            return
        if message.confirmed:
            await self._quit_confirmed(True)
        elif self.dashboard_active and self.query(LadderView):
            self.ladder.focus(scroll_visible=False)

    async def _quit_confirmed(self, confirmed: bool | None) -> None:
        if confirmed:
            await self.stop_trace()
            await self._stop_discovery()
            await self.projection.close()
            self._shutting_down = True
            self.exit()

    async def on_unmount(self) -> None:
        self._shutting_down = True
        await self.stop_trace()
        await self._stop_discovery()
        await self.projection.close()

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
