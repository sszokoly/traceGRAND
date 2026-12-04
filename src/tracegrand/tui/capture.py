"""App-owned ATA capture work and serialized trace syslog configuration.

One lock owns the HTTP session. Busy admission happens before scheduling work;
extra clicks are rejected, never queued or used to cancel an earlier mutation.
Only read-only status is retried. Closing cancels and awaits local work, not
remote capture, and never schedules remote cleanup before a usable PCAP exists.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol

from ..ata import ATAError, ATAProtocolError, CaptureState, PortStatusSnapshot
from ..capture_export import CaptureExport, ExportError, local_now, validate_serial


CaptureAction = Literal["start", "stop", "download"]
Severity = Literal["information", "warning", "error"]


class CaptureClient(Protocol):
    """The controller owns and closes clients returned by its factory."""

    async def packet_capture_status(self) -> CaptureState: ...
    async def packet_capture_start(self) -> None: ...
    async def packet_capture_stop(self) -> None: ...
    async def packet_capture_delete(self) -> None: ...
    async def packet_capture_download(self, destination: str | Path) -> Path: ...
    async def system_serial_number(self) -> str: ...
    async def port_status(self) -> PortStatusSnapshot: ...
    async def syslog_enable(
        self, destination: str, *, level: str = "DEBUG", include_sip: bool = True,
    ) -> None: ...
    async def aclose(self) -> None: ...


@dataclass(frozen=True, slots=True)
class CaptureSnapshot:
    """Presentation state that survives diagnostic-control recomposition."""

    enabled: bool = True
    state: CaptureState | None = None
    busy: CaptureAction | None = None
    configuring_syslog: bool = False
    unavailable: str = "Checking ATA capture status."

    @property
    def running(self) -> bool:
        return self.state is not None and self.state.state == "Capturing"

    @property
    def label(self) -> str:
        return "Stop" if self.running else "Start"

    @property
    def toggle_enabled(self) -> bool:
        return (
            self.enabled and self.state is not None and self.busy is None
            and self.state.state in ("Idle", "Capturing")
            and not self.configuring_syslog
        )

    @property
    def download_enabled(self) -> bool:
        return (
            self.toggle_enabled and not self.running
            and self.state is not None and self.state.exists
        )

    @property
    def explanation(self) -> str:
        if not self.enabled:
            return "ATA access disabled (--no-discovery)."
        if self.busy:
            return f"Capture {self.busy} in progress."
        if self.configuring_syslog:
            return "Setting up ATA syslog."
        if self.state is None:
            return self.unavailable
        if self.state.state not in ("Idle", "Capturing"):
            return "ATA capture status unavailable."
        if self.running:
            return "Stop capture before downloading."
        if not self.state.exists:
            return "No ATA capture is available to download."
        return "A stopped ATA capture is available to download."


class _Unconfirmed(ATAError):
    """An acknowledged mutation did not reach its expected observable state."""


async def _disk[T](
    operation: Callable[[], T], cancel: Callable[[], None] | None = None,
) -> T:
    """Signal cooperative cancellation, then settle even repeatedly cancelled I/O."""
    task = asyncio.create_task(asyncio.to_thread(operation))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        if cancel is not None:
            cancel()
        # Shield every wait: another cancellation must not cancel the to_thread
        # task and make it appear settled while its filesystem worker continues.
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
            except OSError:
                break
        if not task.cancelled():
            try:
                task.result()
            except OSError:
                pass
        raise


class CaptureController:
    """Own capture state, one session, polling, and one admitted action.

    Factories and the local export clock are injectable; tests need no ATA.
    Notifications contain fixed, secret-safe text, never raw ATA exceptions.
    """

    def __init__(
        self,
        client_factory: Callable[[], CaptureClient],
        *,
        enabled: bool = True,
        changed: Callable[[CaptureSnapshot], None] = lambda snapshot: None,
        notify: Callable[[str, Severity], None] = lambda text, severity: None,
        directory: Path | None = None,
        clock: Callable[[], datetime] = local_now,
        poll_interval: float = 2.0,
        confirm_interval: float = 0.25,
    ) -> None:
        self.client_factory = client_factory
        self.changed = changed
        self.notify = notify
        self.directory = directory if directory is not None else Path.cwd() / "captures"
        self.clock = clock
        self.poll_interval = poll_interval
        self.confirm_interval = confirm_interval
        self.snapshot = CaptureSnapshot(enabled=enabled)
        self.last_download: Path | None = None
        self.last_failed_download: Path | None = None
        self._published: Path | None = None
        self._export: CaptureExport | None = None
        self._download_stage = "preflight"
        self._remote_delete_requested = False
        self._client: CaptureClient | None = None
        self._lock = asyncio.Lock()
        self._poll_task: asyncio.Task[None] | None = None
        self._action_task: asyncio.Task[None] | None = None
        self._close_task: asyncio.Task[None] | None = None
        self._closing = False
        self._warned_unavailable = False

    def _update(self, **changes) -> None:
        snapshot = replace(self.snapshot, **changes)
        if snapshot != self.snapshot:
            self.snapshot = snapshot
            if not self._closing:
                self.changed(snapshot)

    def _notice(self, text: str, severity: Severity = "information") -> None:
        if not self._closing:
            self.notify(text, severity)

    def _check_open(self) -> None:
        if self._closing:
            raise asyncio.CancelledError

    def _connection(self) -> CaptureClient:
        self._check_open()
        if self._client is None:
            self._client = self.client_factory()
        return self._client

    async def _discard_client(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            await client.aclose()

    async def _status(self) -> CaptureState:
        state = await self._connection().packet_capture_status()
        self._check_open()
        if state.state not in ("Idle", "Capturing"):
            raise ATAProtocolError("ATA packet-capture state is unavailable")
        self._warned_unavailable = False
        self._update(state=state)
        return state

    def _unavailable(self, *, warn: bool) -> None:
        self._update(state=None, unavailable="ATA capture status unavailable.")
        if warn and not self._warned_unavailable:
            self._notice("ATA capture status unavailable.", "warning")
        self._warned_unavailable = True

    async def refresh(self) -> bool:
        if (
            self._closing or not self.snapshot.enabled or self.snapshot.busy
            or self.snapshot.configuring_syslog
            or self._lock.locked()
        ):
            return False
        async with self._lock:
            try:
                await self._status()
            except (ATAError, OSError):
                await self._discard_client()
                self._unavailable(warn=True)
                return False
        return True

    async def enable_syslog(self, destination: str) -> None:
        """Use the same session/lock; the trace owns cancellation of this call."""
        self._check_open()
        if not self.snapshot.enabled:
            return
        self._update(configuring_syslog=True)
        try:
            async with self._lock:
                try:
                    await self._connection().syslog_enable(
                        destination, level="DEBUG", include_sip=True,
                    )
                    self._check_open()
                except (ATAError, OSError, asyncio.CancelledError):
                    # A cancelled/uncertain write must not leave this session
                    # in use by the next capture operation. Never replay it.
                    await self._discard_client()
                    self._unavailable(warn=False)
                    raise
        finally:
            self._update(configuring_syslog=False)

    async def read_port_status(self, timeout: float) -> PortStatusSnapshot | None:
        """Observe registration with the owned session, not capture presentation.

        None means offline or deferred behind an admitted action/configuration,
        not a failed observation. Lock wait is outside the overall HTTP deadline.
        A failed/cancelled read discards only its uncertain session under the lock;
        no capture state, notice, or mutating request is changed or replayed.
        The trace owns cancellation/await of this call before final client close.
        """
        self._check_open()
        if not self.snapshot.enabled or self.snapshot.busy or self.snapshot.configuring_syslog:
            return None
        async with self._lock:
            self._check_open()
            if self.snapshot.busy or self.snapshot.configuring_syslog:
                return None
            try:
                async with asyncio.timeout(timeout):
                    snapshot = await self._connection().port_status()
                    self._check_open()
                    return snapshot
            except (ATAError, OSError, TimeoutError, asyncio.CancelledError):
                await self._discard_client()
                raise

    def start(self) -> None:
        """Begin read-only polling once optional hardware discovery has settled."""
        if self.snapshot.enabled and not self._closing and self._poll_task is None:
            self._poll_task = asyncio.create_task(self._poll(), name="ata-capture-status")

    async def _poll(self) -> None:
        while not self._closing:
            await self.refresh()
            await asyncio.sleep(self.poll_interval)

    def request(self, action: CaptureAction) -> bool:
        """Admit once, synchronously; never queue or replace an active action."""
        if self._closing or not self.snapshot.toggle_enabled:
            return False
        if action == "download" and not self.snapshot.download_enabled:
            return False
        if action == "start" and self.snapshot.running:
            return False
        if action == "stop" and not self.snapshot.running:
            return False
        self._published = None
        self._export = None
        self._download_stage = "preflight"
        self._remote_delete_requested = False
        self._update(busy=action)
        self._action_task = asyncio.create_task(self._act(action), name=f"ata-capture-{action}")
        return True

    async def wait(self) -> None:
        """Wait for the currently admitted action (also useful to test ordering)."""
        if self._action_task is not None:
            await asyncio.shield(self._action_task)

    async def _confirm(self, predicate: Callable[[CaptureState], bool]) -> None:
        for attempt in range(3):
            if predicate(await self._status()):
                return
            if attempt < 2:
                await asyncio.sleep(self.confirm_interval)
        raise _Unconfirmed("ATA capture command could not be confirmed")

    async def _act(self, action: CaptureAction) -> None:
        try:
            async with self._lock:
                state = await self._status()
                client = self._connection()
                if action == "start" and state.state == "Idle":
                    if state.exists:
                        self._check_open()
                        await client.packet_capture_delete()
                        await self._confirm(lambda value: value.state != "Capturing" and not value.exists)
                    self._check_open()
                    await client.packet_capture_start()
                    await self._confirm(lambda value: value.state == "Capturing")
                    self._notice("Capture started")
                elif action == "stop" and state.state == "Capturing":
                    self._check_open()
                    await client.packet_capture_stop()
                    await self._confirm(lambda value: value.state != "Capturing")
                    self._notice("Capture stopped")
                elif action == "download" and state.state == "Idle" and state.exists:
                    await self._download(client)
        except (ATAError, OSError) as error:
            # A timeout may have changed the device. Reconnect and observe,
            # without replaying any mutating request.
            async with self._lock:
                await self._discard_client()
                try:
                    await self._status()
                except (ATAError, OSError):
                    await self._discard_client()
                    self._unavailable(warn=False)
            if action == "download":
                self._download_problem(error)
            else:
                self._notice(f"Capture {action} failed or could not be confirmed.", "error")
        finally:
            self._update(busy=None)

    def _record_export(self, export: CaptureExport) -> None:
        if export.published is not None:
            self._published = self.last_download = export.published
        if export.diagnostic is not None:
            self.last_failed_download = export.diagnostic

    def _download_problem(self, error: ATAError | OSError) -> None:
        """Only own fixed export errors and owned paths may reach presentation."""
        export = self._export
        local_cleanup = export is not None and (
            export.cleanup_failed or self._download_stage == "temporary cleanup"
        )
        if self._published is not None:
            if local_cleanup and not self._remote_delete_requested:
                detail = "Local temporary cleanup failed; remote Delete was not requested."
            elif local_cleanup:
                detail = "Local or remote cleanup did not complete or could not be confirmed."
            else:
                detail = "Remote cleanup did not complete or could not be confirmed."
            self._notice(f"Saved PCAP: {self._published}. {detail}", "warning")
            return
        # ExportError messages are constructed from fixed internal stages and
        # reasons. Never echo an ATA exception or arbitrary filesystem error.
        message = str(error) if isinstance(error, ExportError) else (
            f"Capture export {self._download_stage} failed"
        )
        message += "; ATA copy was not deleted."
        if export is not None:
            if export.diagnostic is not None:
                message += f" Input retained: {export.diagnostic}."
            elif export.raw_complete:
                message += " Diagnostic input could not be retained."
            if export.retention_failed:
                message += " Diagnostic retention was limited by local storage or permissions."
            if export.cleanup_failed:
                message += " Partial local cleanup did not complete."
        self._notice(message, "error")

    async def _download(self, client: CaptureClient) -> None:
        self._download_stage = "identity"
        serial = await client.system_serial_number()
        self._check_open()
        validate_serial(serial)
        self._download_stage = "preparation"
        # Construct the export off the input loop along with its filesystem
        # stages. A cancelled constructor has not created staging or payload.
        export = await _disk(lambda: CaptureExport(self.directory, serial, clock=self.clock))
        self._export = export
        failure: BaseException | None = None
        try:
            await _disk(export.prepare, export.cancel)
            self._check_open()
            self._download_stage = export.stage = "transfer"
            self._notice("Download started")
            assert export.path is not None
            await client.packet_capture_download(export.path)
            # Record completion before checking close: a completed raw input is
            # evidence, even if the caller is cancelled before later validation.
            await _disk(export.downloaded, export.cancel)
            self._check_open()
            self._download_stage = "validation"
            await _disk(export.validate, export.cancel)
            self._check_open()
            self._download_stage = "permissions"
            await _disk(export.grant_read, export.cancel)
            self._check_open()
            self._download_stage = "publication"
            await _disk(export.publish, export.cancel)
            self._record_export(export)
            self._check_open()
            self._download_stage = "temporary cleanup"
            await _disk(export.finish)
            if export.cleanup_failed or not export.cleanup_complete:
                raise ExportError("temporary cleanup")
            self._check_open()
            self._download_stage = "remote cleanup"
            state = await self._status()
            if state.state == "Capturing":
                self._notice(
                    f"Saved PCAP: {export.published}. Remote cleanup deferred; capture is running.",
                    "warning",
                )
                return
            elif state.exists:
                self._check_open()
                self._remote_delete_requested = True
                await client.packet_capture_delete()
                await self._confirm(lambda value: not value.exists)
            self._notice(f"Saved PCAP: {export.published}")
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                await _disk(export.finish)
            except OSError:
                # Do not replace an original failure/cancellation with cleanup
                # noise. The export's flags retain any cleanup limitation.
                if failure is None:
                    raise
            finally:
                self._record_export(export)

    def begin_close(self) -> None:
        """Reject new work immediately, before other app cleanup can yield."""
        if self._closing:
            return
        self._closing = True
        for task in (self._poll_task, self._action_task):
            if task is not None and not task.done():
                task.cancel()

    async def close(self) -> None:
        """Idempotently settle local workers and HTTP; never mutate the ATA."""
        self.begin_close()
        if self._close_task is None:
            self._close_task = asyncio.create_task(self._finish_close(), name="ata-capture-close")
        try:
            await asyncio.shield(self._close_task)
        except asyncio.CancelledError:
            await self._close_task
            raise

    async def _finish_close(self) -> None:
        await asyncio.gather(
            *(task for task in (self._poll_task, self._action_task) if task is not None),
            return_exceptions=True,
        )
        async with self._lock:
            await self._discard_client()
