"""FXS recording lifecycle driven by the existing shared device owner.

No independent session, lock, poll task, or shutdown owner is created here.
Snapshots survive widget recomposition; only explicit Stop enters auto-save.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
import math
from pathlib import Path
import re
from typing import TYPE_CHECKING, Literal, Protocol

from ..ata import ATAError, ATAProtocolError, FXSRecordingState
from ..capture_export import local_now
from ..recording_export import RecordingExport, RecordingExportError

if TYPE_CHECKING:
    from .capture import CaptureController


RecordingAction = Literal["start", "stop", "retry_save"]


class RecordingCleanupClient(Protocol):
    async def fxs_recording_status(self) -> FXSRecordingState: ...
    async def fxs_recording_stop(self, *, port: int = 1) -> None: ...
    async def fxs_recording_delete(self) -> None: ...


def idle(state: FXSRecordingState | None) -> bool:
    return state is not None and state.state == "0"


def occupied(state: FXSRecordingState | None) -> bool:
    return state is not None and state.state.partition(",")[0] in ("2", "3")


def active_port(state: FXSRecordingState | None) -> int | None:
    if state is None:
        return None
    match = re.fullmatch(r"[23],(?:FXS(?: port )?)?([1-9][0-9]*)", state.state)
    if match is None:
        return None
    try:
        port = int(match[1])
    except ValueError:
        return None
    return port if state.port == port else None


@dataclass(frozen=True, slots=True)
class RecordingSnapshot:
    enabled: bool = True
    state: FXSRecordingState | None = None
    ports: tuple[int, ...] = ()
    busy: RecordingAction | None = None
    blocked: bool = False
    retry_port: int | None = None
    attempts: int = 0
    unavailable: str = "Checking ATA recording status."

    def label(self, port: int) -> str:
        if active_port(self.state) == port:
            return "Stop"
        if self.retry_port == port and (0 < self.attempts < 3 or self.busy == "retry_save"):
            return "Retry save"
        return "Start"

    def action(self, port: int) -> RecordingAction:
        return {"Stop": "stop", "Retry save": "retry_save"}.get(self.label(port), "start")

    def button_enabled(self, port: int) -> bool:
        return (
            self.enabled and port in self.ports and self.busy is None and not self.blocked
            and (idle(self.state) or active_port(self.state) is not None)
        )

    def explanation(self, port: int) -> str:
        if not self.enabled:
            return "ATA access disabled (--no-discovery)."
        if port not in self.ports:
            return "Recording requires an eligible connected or explicitly selected FXS port."
        if self.busy or self.blocked:
            return "ATA diagnostic action or syslog setup in progress."
        if not idle(self.state) and active_port(self.state) is None:
            return self.unavailable
        if self.label(port) == "Retry save":
            return f"Retry recording save (next attempt {self.attempts + 1}/3)."
        if self.label(port) == "Stop":
            return "Stop this recording and automatically save its WAV."
        return "Start recording; an old stopped ATA recording will be discarded."


class RecordingController:
    """A lifecycle helper; all work belongs to the shared CaptureController."""

    def __init__(
        self,
        owner: CaptureController,
        *,
        changed: Callable[[RecordingSnapshot], None] = lambda snapshot: None,
        directory: Path | None = None,
        clock: Callable[[], datetime] = local_now,
        start_timeout: float = 5.0,
        stop_timeout: float = 5.0,
        ready_timeout: float = 5.0,
    ) -> None:
        if any(not math.isfinite(value) or value <= 0 for value in (
            start_timeout, stop_timeout, ready_timeout,
        )):
            raise ValueError("recording timeouts must be positive and finite")
        self.owner = owner
        self.changed = changed
        self.directory = directory if directory is not None else Path.cwd() / "recordings"
        self.clock = clock
        self.start_timeout = start_timeout
        self.stop_timeout = stop_timeout
        self.ready_timeout = ready_timeout
        self.snapshot = RecordingSnapshot(enabled=owner.snapshot.enabled)
        self.origin_port: int | None = None
        self.last_download: Path | None = None
        self.export: RecordingExport | None = None
        self.uncertain_mutations: set[str] = set()
        self.stage = "preflight"
        self._warned_unavailable = False
        self._replacement_pending = False

    def _update(self, **changes) -> None:
        snapshot = replace(self.snapshot, **changes)
        if snapshot != self.snapshot:
            self.snapshot = snapshot
            if not self.owner._closing:
                self.changed(snapshot)

    def set_ports(self, ports: tuple[int, ...]) -> None:
        self._update(ports=tuple(sorted(set(ports))))

    def set_blocked(self, blocked: bool) -> None:
        self._update(blocked=blocked)

    def unavailable(self, *, warn: bool) -> None:
        self._update(state=None, unavailable="ATA recording status unavailable.")
        if warn and not self._warned_unavailable:
            self.owner._notice("ATA recording status unavailable.", "warning")
        self._warned_unavailable = True

    async def observe(self) -> FXSRecordingState:
        state = await self.owner._connection().fxs_recording_status()
        self.owner._check_open()
        if not isinstance(state, FXSRecordingState) or not isinstance(state.exists, bool):
            raise ATAProtocolError("ATA recording status unavailable")
        if not idle(state) and not occupied(state):
            raise ATAProtocolError("ATA recording status unavailable")
        changes = {"state": state}
        port = active_port(state)
        if port is not None:
            if self.snapshot.retry_port is not None or self.origin_port != port:
                changes.update(retry_port=None, attempts=0)
            self.origin_port = port
            self._replacement_pending = False
        if idle(state):
            self.uncertain_mutations.discard("stop")
            if not state.exists:
                self.uncertain_mutations.discard("delete")
                if self._replacement_pending:
                    changes.update(retry_port=None, attempts=0)
                    self.origin_port = None
                    self._replacement_pending = False
        self._warned_unavailable = False
        self._update(**changes)
        return state

    async def refresh(self) -> bool:
        owner = self.owner
        if (
            owner._closing or not self.snapshot.enabled or self.snapshot.busy
            or self.snapshot.blocked or owner._lock.locked()
        ):
            return False
        async with owner._lock:
            try:
                await self.observe()
            except (ATAError, OSError):
                await owner._discard_client()
                self.unavailable(warn=True)
                return False
        return True

    def admit(self, action: RecordingAction, port: int) -> bool:
        if not self.snapshot.button_enabled(port) or self.snapshot.action(port) != action:
            return False
        self.export = None
        self.stage = "preflight"
        self._update(busy=action)
        return True

    async def _wait(self, predicate: Callable[[FXSRecordingState], bool]) -> FXSRecordingState:
        while True:
            state = await self.observe()
            if predicate(state):
                return state
            await asyncio.sleep(self.owner.confirm_interval)

    async def act(self, action: RecordingAction, port: int, deadline: float) -> None:
        owner = self.owner
        try:
            if action == "start":
                async with asyncio.timeout_at(deadline):
                    async with owner._lock:
                        await self._start(port)
            else:
                async with owner._lock:
                    if action == "stop":
                        await self._stop(port)
                    elif self.snapshot.retry_port == port:
                        await self._save(port)
        except (ATAError, OSError):
            # Notify before read-only reconciliation/transport teardown could
            # add another wait after the overall Start deadline has expired.
            owner._notice(f"FXS PORT{port} recording {action.replace('_', ' ')} failed or timed out.", "error")
            async with owner._lock:
                self.unavailable(warn=False)
                await owner._discard_client()
        finally:
            self._update(busy=None)
            owner._update(recording_busy=False)

    async def _start(self, port: int) -> None:
        state = await self.observe()
        if occupied(state):
            current = active_port(state)
            self.owner._notice(
                f"FXS PORT{current} is already recording." if current is not None
                else "An ATA port is already recording; Start ignored.",
                "warning",
            )
            return
        if not idle(state):
            raise ATAProtocolError("ATA recording is not idle")
        if state.exists:
            self._replacement_pending = True
            self.uncertain_mutations.add("delete")
            await self.owner._connection().fxs_recording_delete()
            await self._wait(lambda value: idle(value) and not value.exists)
        self._update(retry_port=None, attempts=0)
        self.origin_port = None
        self.owner._check_open()
        await self.owner._connection().fxs_recording_start(port=port)
        await self._wait(lambda value: active_port(value) == port)
        self.owner._notice(f"FXS PORT{port} recording started.")

    async def _stop(self, port: int) -> None:
        async with asyncio.timeout(self.stop_timeout):
            state = await self.observe()
            current = active_port(state)
            if occupied(state) and current != port:
                self.owner._notice("Active recording port changed; Stop ignored.", "warning")
                return
            if current == port:
                self.uncertain_mutations.add("stop")
                try:
                    await self.owner._connection().fxs_recording_stop(port=port)
                except (ATAError, OSError):
                    await self.owner._discard_client()
                await self._wait(idle)
            elif not idle(state) or self.origin_port != port:
                self.owner._notice("Recording state changed; Stop ignored.", "warning")
                return
        self.owner._notice(f"FXS PORT{port} recording stopped.")
        await self._save(port)

    async def _ready(self) -> None:
        async with asyncio.timeout(self.ready_timeout):
            while True:
                state = await self.observe()
                if not idle(state):
                    raise ATAProtocolError("Recording is not stopped")
                if state.exists:
                    return
                await asyncio.sleep(self.owner.confirm_interval)

    async def _export_wav(self, port: int) -> Path:
        # Imported at execution time to keep the shared owner's generic worker
        # in one place without a module-import cycle.
        from .capture import _disk

        self.stage = "preparation"
        export = await _disk(lambda: RecordingExport(self.directory, clock=self.clock))
        self.export = export
        failure: BaseException | None = None
        try:
            await _disk(export.prepare, export.cancel)
            self.owner._check_open()
            self.stage = "transfer"
            self.owner._notice(f"FXS PORT{port} recording download started.")
            assert export.path is not None
            await self.owner._connection().fxs_recording_download(export.path)
            await _disk(export.downloaded, export.cancel)
            self.owner._check_open()
            self.stage = "validation"
            await _disk(export.validate, export.cancel)
            self.owner._check_open()
            self.stage = "publication"
            await _disk(export.publish, export.cancel)
            self.owner._check_open()
            self.stage = "temporary cleanup"
            await _disk(export.finish)
            if export.cleanup_failed or not export.cleanup_complete:
                raise RecordingExportError("temporary cleanup")
            assert export.published is not None
            return export.published
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                await _disk(export.finish)
            except OSError:
                if failure is None:
                    raise
            finally:
                if export.published is not None:
                    self.last_download = export.published

    async def _discard(self) -> str:
        """One automatic, state-guarded Delete; never Stop or replay intent."""
        async with asyncio.timeout(self.ready_timeout):
            state = await self.observe()
            if not idle(state):
                return "Remote cleanup deferred; recording is active."
            if not state.exists:
                return "ATA recording is absent."
            if "delete" in self.uncertain_mutations:
                return "Remote Delete remains unconfirmed; it was not repeated."
            self.uncertain_mutations.add("delete")
            await self.owner._connection().fxs_recording_delete()
            await self._wait(lambda value: idle(value) and not value.exists)
            return "ATA recording deleted."

    async def _save(self, port: int) -> None:
        attempt = self.snapshot.attempts + 1
        self._update(attempts=attempt)
        self.export = None
        self.stage = "readiness"
        try:
            await self._ready()
            path = await self._export_wav(port)
            self.owner._check_open()
            self.stage = "remote cleanup"
            detail = await self._discard()
            self._update(retry_port=None, attempts=0)
            self.owner._notice(
                f"Saved WAV: {path}. {detail}",
                "warning" if "deferred" in detail or "unconfirmed" in detail else "information",
            )
        except (ATAError, OSError) as error:
            changed_recording = occupied(self.snapshot.state)
            if isinstance(error, (ATAError, TimeoutError)) and not changed_recording:
                self.unavailable(warn=False)
                await self.owner._discard_client()
            export = self.export
            if export is not None and export.published is not None:
                self._update(retry_port=None, attempts=0)
                self.owner._notice(
                    f"Saved WAV: {export.published}. {self.stage.capitalize()} did not complete or could not be confirmed.",
                    "warning",
                )
                return
            message = f"FXS PORT{port} save attempt {attempt}/3 failed at {self.stage}."
            if export is not None and export.cleanup_failed:
                message += f" Temporary cleanup incomplete: {export.staging}."
            if attempt < 3:
                # If a new active session was observed, never attach old retries
                # to it. Otherwise preserve recovery even across unavailable status.
                if not occupied(self.snapshot.state):
                    self._update(retry_port=port, attempts=attempt)
                    message += " ATA copy was not deleted; use Retry save."
                else:
                    self._update(retry_port=None, attempts=0)
                    message += " Recording changed; old recovery ended."
            else:
                self._update(retry_port=None, attempts=3)
                self.origin_port = None
                try:
                    message += " " + await self._discard()
                except (ATAError, OSError):
                    self.unavailable(warn=False)
                    await self.owner._discard_client()
                    message += " Remote Delete failed or remains unconfirmed."
            self.owner._notice(message, "error")

    async def _cleanup_status(self, client: RecordingCleanupClient) -> FXSRecordingState:
        """Closing-time observation uses the exclusive cleanup client, not UI."""
        state = await client.fxs_recording_status()
        if (
            not isinstance(state, FXSRecordingState) or not isinstance(state.exists, bool)
            or (not idle(state) and active_port(state) is None)
        ):
            raise ATAProtocolError("ATA recording cleanup status unavailable")
        if idle(state):
            self.uncertain_mutations.discard("stop")
            if not state.exists:
                self.uncertain_mutations.discard("delete")
        return state

    async def _cleanup_wait(
        self, client: RecordingCleanupClient, predicate: Callable[[FXSRecordingState], bool],
    ) -> FXSRecordingState:
        for attempt in range(3):
            state = await self._cleanup_status(client)
            if predicate(state):
                return state
            if attempt < 2:
                await asyncio.sleep(self.owner.confirm_interval)
        raise ATAProtocolError("ATA recording cleanup could not be confirmed")

    async def cleanup(self, client: RecordingCleanupClient) -> None:
        """Silent bounded stage; its owner supplies the overall remote deadline."""
        state = await self._cleanup_status(client)
        port = active_port(state)
        if port is not None:
            if "stop" not in self.uncertain_mutations:
                self.uncertain_mutations.add("stop")
                try:
                    await client.fxs_recording_stop(port=port)
                except (ATAError, OSError):
                    # Never resend an uncertain Stop; read-only evidence can
                    # still independently authorize the different Delete.
                    pass
            state = await self._cleanup_wait(client, idle)
            if not state.exists:
                for attempt in range(3):
                    state = await self._cleanup_status(client)
                    if not idle(state):
                        return
                    if state.exists:
                        break
                    if attempt < 2:
                        await asyncio.sleep(self.owner.confirm_interval)
        if idle(state) and state.exists and "delete" not in self.uncertain_mutations:
            self.uncertain_mutations.add("delete")
            await client.fxs_recording_delete()
            await self._cleanup_wait(client, lambda value: idle(value) and not value.exists)
