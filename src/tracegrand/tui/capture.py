"""App-owned ATA capture work and serialized trace syslog configuration.

One lock owns the HTTP session. Busy admission happens before scheduling work;
extra clicks are rejected, never queued or used to cancel an earlier mutation.
Only read-only status is retried. Closing cancels and awaits local work, not
remote capture, and never schedules remote cleanup for an incomplete ZIP.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal, Protocol
from uuid import uuid4

from ..ata import ATAError, CaptureState, PortStatusSnapshot


CaptureAction = Literal["start", "stop", "download"]
Severity = Literal["information", "warning", "error"]


class CaptureClient(Protocol):
    """The controller owns and closes clients returned by its factory."""

    async def packet_capture_status(self) -> CaptureState: ...
    async def packet_capture_start(self) -> None: ...
    async def packet_capture_stop(self) -> None: ...
    async def packet_capture_delete(self) -> None: ...
    async def packet_capture_download(self, destination: str | Path) -> Path: ...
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
        if self.running:
            return "Stop capture before downloading."
        if not self.state.exists:
            return "No ATA capture is available to download."
        return "A stopped ATA capture is available to download."


def archive_name() -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    return f"capture-{stamp}-{uuid4().hex[:12]}.zip"


class CaptureArchive:
    """Own only a private staging directory; never overwrite a saved archive.

    Filesystem methods run in a thread. Recording their results here lets the
    cancelling coroutine settle that thread and clean up even if cancellation
    arrives while a directory is being created or a ZIP is being published.
    """

    def __init__(self, directory: Path, name: Callable[[], str]) -> None:
        self.directory = directory
        self.name = name
        self.temporary: TemporaryDirectory[str] | None = None
        self.path: Path | None = None
        self.published: Path | None = None

    def prepare(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        self.temporary = TemporaryDirectory(prefix=".capture-", dir=self.directory)
        self.path = Path(self.temporary.name) / "archive.zip"

    def publish(self) -> None:
        assert self.path is not None
        name = self.name()
        if Path(name).name != name or not name.endswith(".zip"):
            raise OSError("Invalid capture archive name")
        destination = self.directory / name
        suffix = 0
        while True:
            try:
                # link() creates the final name atomically and refuses to
                # replace existing files or symlinks, unlike Path.replace().
                os.link(self.path, destination)
            except FileExistsError:
                suffix += 1
                destination = self.directory / f"{Path(name).stem}-{suffix}.zip"
            else:
                self.published = destination
                return

    def cleanup(self) -> None:
        if self.temporary is not None:
            self.temporary.cleanup()


class _Unconfirmed(ATAError):
    """An acknowledged mutation did not reach its expected observable state."""


async def _disk[T](operation: Callable[[], T]) -> T:
    """Do not abandon dispatched filesystem work on cancellation."""
    task = asyncio.create_task(asyncio.to_thread(operation))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        # close() cancels each owner once. Settle its filesystem work before
        # the caller's finally block removes staging or closes resources.
        try:
            await task
        except OSError:
            pass
        raise


class CaptureController:
    """Own capture state, one session, polling, and one admitted action.

    Factories and name sources are injectable; tests need no physical ATA.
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
        name: Callable[[], str] = archive_name,
        poll_interval: float = 2.0,
        confirm_interval: float = 0.25,
    ) -> None:
        self.client_factory = client_factory
        self.changed = changed
        self.notify = notify
        self.directory = directory
        self.name = name
        self.poll_interval = poll_interval
        self.confirm_interval = confirm_interval
        self.snapshot = CaptureSnapshot(enabled=enabled)
        self.last_download: Path | None = None
        self._published: Path | None = None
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
                if action == "start" and state.state != "Capturing":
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
                elif action == "download" and state.state != "Capturing" and state.exists:
                    await self._download(client)
        except (ATAError, OSError):
            # A timeout may have changed the device. Reconnect and observe,
            # without replaying any mutating request.
            async with self._lock:
                await self._discard_client()
                try:
                    await self._status()
                except (ATAError, OSError):
                    await self._discard_client()
                    self._unavailable(warn=False)
            if action == "download" and self._published is not None:
                self._notice(
                    f"Saved ZIP: {self._published}. Remote cleanup did not complete or could not be confirmed.",
                    "warning",
                )
            elif action == "download":
                self._notice("Capture download failed; ATA copy was not deleted.", "error")
            else:
                self._notice(f"Capture {action} failed or could not be confirmed.", "error")
        finally:
            self._update(busy=None)

    async def _download(self, client: CaptureClient) -> None:
        archive = CaptureArchive(self.directory or Path.cwd() / "captures", self.name)
        try:
            await _disk(archive.prepare)
            self._check_open()
            self._notice("Download started")
            assert archive.path is not None
            await client.packet_capture_download(archive.path)
            self._check_open()
            await _disk(archive.publish)
            self._published = self.last_download = archive.published
            await _disk(archive.cleanup)
            state = await self._status()
            if state.state == "Capturing":
                self._notice(
                    f"Saved ZIP: {archive.published}. Remote cleanup deferred; capture is running.",
                    "warning",
                )
            elif state.exists:
                self._check_open()
                await client.packet_capture_delete()
                await self._confirm(lambda value: not value.exists)
        finally:
            if archive.published is not None:
                self._published = self.last_download = archive.published
            await _disk(archive.cleanup)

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
