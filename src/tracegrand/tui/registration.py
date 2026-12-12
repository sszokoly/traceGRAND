"""Trace-owned registration observations, independent of capture presentation.

Stopped/starting/first-pending is blank. A completed failed read is unavailable;
deferral and cancellation are not failures. Only ready live tracing admits a
worker. Keep that policy in should_poll_registration, not in the refresh loop.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
import math
from typing import Literal

from rich.cells import cell_len
from rich.text import Text
from textual.strip import Strip
from textual.widget import Widget

from ..ata import ATAError, PortStatusSnapshot
from .ladder import LadderModel
from .viewport import HorizontalViewport


RegistrationState = Literal["registered", "unregistered", "unavailable"]
StatusReader = Callable[[float], Awaitable[PortStatusSnapshot | None]]


def registration_marker(state: RegistrationState) -> str:
    """Use literal N/A: the user's terminal could not render either overlay."""
    if state == "registered":
        return "\u25cf"
    if state == "unregistered":
        return "\u25cb"
    return "N/A"


def positive_seconds(value: float | str) -> float:
    """Accept finite positive seconds, including fractional CLI input."""
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("must be a positive, finite number of seconds") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("must be a positive, finite number of seconds")
    return seconds


def should_poll_registration(*, trace_ready: bool, ata_enabled: bool) -> bool:
    """The one policy boundary for future changes to trace-scoped polling."""
    return trace_ready and ata_enabled


@dataclass(frozen=True, slots=True)
class RegistrationSnapshot:
    """Only observed, known FXS ports; an empty tuple paints nothing."""

    states: tuple[tuple[str, RegistrationState], ...] = ()


def registration_snapshot(
    ports: Mapping[str, str], fields: Mapping[str, str] | None,
) -> RegistrationSnapshot:
    """Interpret verified registration fields without modifying raw identities."""
    known: dict[str, RegistrationState] = {
        "Registered": "registered", "Not Registered": "unregistered",
    }
    states: list[tuple[str, RegistrationState]] = []
    for key, label in ports.items():
        if not key.startswith("PORT") or not key[4:].isdigit():
            continue
        port = int(key[4:])
        if not 1 <= port <= 8 or label != f"FXS{port}":
            continue
        raw = fields.get(f"P{4920 + port}") if fields is not None else None
        states.append((key, known.get(raw, "unavailable") if raw is not None else "unavailable"))
    return RegistrationSnapshot(tuple(states))


class RegistrationController:
    """One cancellable sequence per ready trace; no client or session ownership.

    ``ports`` supplies eligible physical live FXS lanes, not all historical
    display lanes. Missing fields fail eligible observations; a historical-only
    lane is absent from this mapping and stays blank, even on read failure.
    """

    def __init__(
        self, read_status: StatusReader, ports: Callable[[], Mapping[str, str]],
        *, interval: float, timeout: float,
        changed: Callable[[RegistrationSnapshot], None] = lambda snapshot: None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.read_status = read_status
        self.ports = ports
        self.interval = positive_seconds(interval)
        self.timeout = positive_seconds(timeout)
        self.changed = changed
        self.sleep = sleep
        self.snapshot = RegistrationSnapshot()
        self.active = False
        self._generation = 0
        self._task: asyncio.Task[None] | None = None
        self._stop_task: asyncio.Task[None] | None = None

    def _update(self, snapshot: RegistrationSnapshot) -> None:
        if snapshot != self.snapshot:
            self.snapshot = snapshot
            self.changed(snapshot)

    def start(self, *, trace_ready: bool, ata_enabled: bool) -> bool:
        if (
            not should_poll_registration(trace_ready=trace_ready, ata_enabled=ata_enabled)
            or self._task is not None
        ):
            return False
        self.active = True
        self._generation += 1
        self._stop_task = None
        self._update(RegistrationSnapshot())
        self._task = asyncio.create_task(
            self._poll(self._generation), name="ata-fxs-registration",
        )
        return True

    async def _poll(self, generation: int) -> None:
        while self.active and generation == self._generation:
            try:
                raw = await self.read_status(self.timeout)
            except (ATAError, OSError, TimeoutError):
                result = registration_snapshot(self.ports(), None)
            else:
                result = registration_snapshot(self.ports(), raw.fields) if raw is not None else None
            if not self.active or generation != self._generation:
                return
            if result is not None:
                self._update(result)
            await self.sleep(self.interval)

    def begin_stop(self) -> None:
        """Invalidate and clear synchronously, before cleanup can yield."""
        self.active = False
        self._generation += 1
        self._update(RegistrationSnapshot())
        if self._task is not None and not self._task.done() and not self._task.cancelling():
            self._task.cancel()

    async def _settle(self, task: asyncio.Task[None]) -> None:
        await asyncio.gather(task, return_exceptions=True)
        if self._task is task:
            self._task = None

    async def stop(self) -> None:
        """Cancel and await once; parent cancellation cannot abandon the read."""
        self.begin_stop()
        task = self._task
        if task is None:
            return
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self._settle(task), name="registration-stop")
        try:
            await asyncio.shield(self._stop_task)
        except asyncio.CancelledError:
            await self._stop_task
            raise


class RegistrationStatusRow(Widget):
    """A fixed-height header surface, sharing the entity title coordinates."""

    COMPONENT_CLASSES = {
        "registration--registered", "registration--unregistered", "registration--unavailable",
    }
    DEFAULT_CSS = """
    $registration-unregistered: gray;
    RegistrationStatusRow { height: 1; overflow: hidden hidden; background: $surface; }
    RegistrationStatusRow > .registration--registered { color: $success; }
    RegistrationStatusRow > .registration--unregistered { color: $registration-unregistered; }
    RegistrationStatusRow > .registration--unavailable { color: $error; }
    """

    def __init__(
        self, model: LadderModel, viewport: HorizontalViewport, controller: RegistrationController,
    ) -> None:
        super().__init__(id="registration-status")
        self.model = model
        self.viewport = viewport
        self.controller = controller

    def apply_snapshot(self) -> None:
        descriptions = {
            "registered": "Registered", "unregistered": "Not Registered",
            "unavailable": "Registration unavailable (status read failed or timed out)",
        }
        self.tooltip = "\n".join(
            f"{self.model.ports[key]}: {descriptions[state]}"
            for key, state in self.controller.snapshot.states if key in self.model.ports
        ) or None
        self.refresh()

    def render_line(self, y: int) -> Strip:
        if y != 0:
            return Strip.blank(self.size.width, self.rich_style)
        states = dict(self.controller.snapshot.states)
        text = Text(style=self.rich_style)
        previous = 0
        for key, center in self.model.centers.items():
            if key in states:
                state = states[key]
                marker = registration_marker(state)
                width = cell_len(marker)
                start = center - width // 2
                text.append(" " * (start - previous))
                text.append(
                    marker,
                    self.get_component_rich_style(f"registration--{state}"),
                )
                previous = start + width
        text.append(" " * (self.model.entity_width - previous))
        start = self.viewport.header_crop + self.viewport.entity_offset
        entities = Strip(list(text.render(self.app.console)), text.cell_len).crop_extend(
            start, start + self.viewport.header_width, self.rich_style,
        )
        return Strip.join([
            Strip.blank(self.viewport.header_start, self.rich_style), entities,
        ]).crop_extend(0, self.size.width, self.rich_style).apply_style(self.rich_style)
