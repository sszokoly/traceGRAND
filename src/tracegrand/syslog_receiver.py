"""Persist-first asynchronous UDP syslog receiver."""

from __future__ import annotations

import asyncio
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import errno
from functools import cache
import os
from pathlib import Path
import re
from typing import Final

import aiofiles


_STOP: Final = object()
_DECIMAL_MEGABYTE: Final = 1_000_000
SYSLOG_PATH = Path("syslog.log")
SIZE = 1
ROTATE = 5
_SYSLOG_FACILITIES: Final = (
    b"kern",
    b"user",
    b"mail",
    b"daemon",
    b"auth",
    b"syslog",
    b"lpr",
    b"news",
    b"uucp",
    b"cron",
    b"authpriv",
    b"ftp",
    b"ntp",
    b"audit",
    b"alert",
    b"clock",
    b"local0",
    b"local1",
    b"local2",
    b"local3",
    b"local4",
    b"local5",
    b"local6",
    b"local7",
)
_SYSLOG_SEVERITIES: Final = (
    b"emerg",
    b"alert",
    b"crit",
    b"err",
    b"warning",
    b"notice",
    b"info",
    b"debug",
)
_RFC3164_TIMESTAMP: Final = (
    rb"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    rb"[ \t]+(?P<day>[0-9]{1,2})[ \t]+"
    rb"(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):"
    rb"(?P<second>[0-5][0-9])"
)
_NAMED_ENVELOPE: Final = re.compile(
    rb"\A(?P<facility>[A-Za-z][A-Za-z0-9_-]*)\."
    rb"(?P<level>[A-Za-z][A-Za-z0-9_-]*):[ \t]+"
    + _RFC3164_TIMESTAMP
    + rb"[ \t]+(?P<hostname>[^ \t\r\n]+)(?P<message>[^\r\n]*)\Z"
)
_PRI_ENVELOPE: Final = re.compile(
    rb"\A<(?P<pri>[0-9]{1,3})>"
    + _RFC3164_TIMESTAMP
    + rb"[ \t]+(?P<hostname>[^ \t\r\n]+)(?P<message>[^\r\n]*)\Z"
)
_MONTH_DAYS: Final = {
    b"Jan": 31,
    b"Feb": 29,
    b"Mar": 31,
    b"Apr": 30,
    b"May": 31,
    b"Jun": 30,
    b"Jul": 31,
    b"Aug": 31,
    b"Sep": 30,
    b"Oct": 31,
    b"Nov": 30,
    b"Dec": 31,
}
_WINDOWS: Final = os.name == "nt"
# INVALID_FUNCTION, NOT_SUPPORTED, CALL_NOT_IMPLEMENTED, INVALID_LEVEL.
_UNSUPPORTED_NAMESPACE_ERRORS: Final = frozenset((1, 50, 120, 124))


class _UnsupportedCaptureNamespace(Exception):
    """An extended namespace request was rejected before it changed any entry."""

    def __init__(self, error: OSError) -> None:
        self.error = error
        super().__init__(str(error))


class _WindowsCaptureIO:
    """Lazy Win32 bindings shared by the receiver and its live-file follower.

    Keep these primitives here so direct source-file receiver execution needs
    no sibling-module imports. No Windows library is loaded until first use.
    """

    def __init__(self) -> None:
        import ctypes
        import msvcrt

        self._ctypes = ctypes
        self._crt = msvcrt
        kernel = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)
        self._create = kernel.CreateFileW
        self._create.argtypes = (
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        )
        self._create.restype = ctypes.c_void_p
        self._close = kernel.CloseHandle
        self._close.argtypes = (ctypes.c_void_p,)
        self._close.restype = ctypes.c_int32
        self._set_info = kernel.SetFileInformationByHandle
        self._set_info.argtypes = (
            ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint32,
        )
        self._set_info.restype = ctypes.c_int32

        class RenameInfo(ctypes.Structure):
            _fields_ = (
                ("Flags", ctypes.c_uint32),
                ("RootDirectory", ctypes.c_void_p),
                ("FileNameLength", ctypes.c_uint32),
                ("FileName", ctypes.c_uint16 * 1),
            )

        self._rename_info = RenameInfo

    def _error(self, path: str | os.PathLike[str]) -> OSError:
        """Snapshot the calling thread's native error before any cleanup."""
        error = getattr(self._ctypes, "WinError")(getattr(self._ctypes, "get_last_error")())
        error.filename = os.fspath(path)
        return error

    def open_handle(
        self,
        path: str | os.PathLike[str],
        access: int,
        attributes: int = 0x80,
    ) -> int:
        """Open an existing entry with read/write/delete sharing, not creation."""
        handle = self._create(
            os.fspath(path), access, 0x1 | 0x2 | 0x4, None, 3, attributes, None,
        )
        if handle is None or handle == self._ctypes.c_void_p(-1).value:
            raise self._error(path)
        return handle

    def close_handle(self, handle: int, path: str | os.PathLike[str]) -> None:
        if not self._close(handle):
            raise self._error(path)

    @contextmanager
    def _management_handle(
        self, path: str | os.PathLike[str],
    ) -> Generator[int, None, None]:
        # DELETE access; operate on the directory entry, not a symlink target.
        handle = self.open_handle(path, 0x00010000, 0x80 | 0x00200000)
        try:
            yield handle
        except BaseException as error:
            try:
                self.close_handle(handle, path)
            except OSError:
                if isinstance(error, _UnsupportedCaptureNamespace):
                    raise  # Never negotiate a fallback with an unsettled handle.
                pass
            raise
        else:
            self.close_handle(handle, path)

    def _set_namespace_info(
        self,
        handle: int,
        kind: int,
        buffer: object,
        size: int,
        path: Path,
    ) -> None:
        if not self._set_info(handle, kind, buffer, size):
            error = self._error(path)
            # Do not interpret generic INVALID_PARAMETER (87), access denial,
            # or a sharing violation as proof that an extension is unavailable.
            if getattr(error, "winerror", None) in _UNSUPPORTED_NAMESPACE_ERRORS:
                raise _UnsupportedCaptureNamespace(error) from error
            raise error

    def replace_capture(self, source: Path, destination: Path) -> None:
        """Atomically replace an archive, including an open delete-sharing target."""
        ctypes = self._ctypes
        encoded = os.path.abspath(destination).encode("utf-16-le", errors="surrogatepass")
        buffer = ctypes.create_string_buffer(ctypes.sizeof(self._rename_info) + len(encoded))
        info = self._rename_info.from_buffer(buffer)
        info.Flags = 0x1 | 0x2  # REPLACE_IF_EXISTS | POSIX_SEMANTICS.
        info.RootDirectory = None
        info.FileNameLength = len(encoded)
        ctypes.memmove(
            ctypes.addressof(buffer) + self._rename_info.FileName.offset, encoded, len(encoded),
        )
        with self._management_handle(source) as handle:
            # FileRenameInfoEx.
            self._set_namespace_info(handle, 22, buffer, ctypes.sizeof(buffer), source)

    def unlink_archive(self, path: Path) -> None:
        """Remove an archive name while existing delete-sharing readers drain it."""
        ctypes = self._ctypes
        flags = ctypes.c_uint32(0x1 | 0x2)  # DELETE | POSIX_SEMANTICS, not IGNORE_READONLY.
        with self._management_handle(path) as handle:
            # FileDispositionInfoEx.
            self._set_namespace_info(handle, 21, ctypes.byref(flags), ctypes.sizeof(flags), path)

    def open_reader(self, path: str, flags: int) -> int:
        """Transfer one read-only Win32 handle to a non-inheritable CRT fd."""
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise ValueError("live capture opener requires read-only existing files")
        handle = self.open_handle(path, 0x80000000)  # GENERIC_READ, not DELETE.
        try:
            descriptor = getattr(self._crt, "open_osfhandle")(
                handle,
                os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0),
            )
        except BaseException:
            try:
                self.close_handle(handle, path)
            except OSError:
                pass  # Preserve the conversion failure, not a cleanup error.
            raise
        try:
            os.set_inheritable(descriptor, False)
        except BaseException:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        return descriptor


@cache
def _windows_capture_io() -> _WindowsCaptureIO:
    return _WindowsCaptureIO()


def _windows_read_opener(path: str, flags: int) -> int:
    """An ordinary binary-open-compatible opener that permits Windows rotation."""
    return _windows_capture_io().open_reader(path, flags)


def _replace_capture(source: Path, destination: Path) -> None:
    if _WINDOWS:
        try:
            _windows_capture_io().replace_capture(source, destination)
        except _UnsupportedCaptureNamespace:
            pass  # The management handle has closed; no entry was changed.
        else:
            return
    source.replace(destination)


def _unlink_archive(path: Path) -> None:
    if _WINDOWS:
        try:
            _windows_capture_io().unlink_archive(path)
        except _UnsupportedCaptureNamespace:
            path.unlink()
            # Traditional Windows deletion can succeed but leave the name
            # pending while a reader is open. Do not silently exceed retention.
            with os.scandir(path.parent) as entries:
                if any(entry.name == path.name for entry in entries):
                    raise OSError(errno.EBUSY, "archive name remains pending after pruning", str(path))
        else:
            return
    else:
        path.unlink()


async def _settle_capture_task[T](task: asyncio.Task[T]) -> T:
    """Finish owned capture I/O before propagating even repeated cancellation."""
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        if not task.cancelled():
            task.exception()
        raise asyncio.CancelledError
    return task.result()


@dataclass(frozen=True, slots=True)
class _CaptureItem:
    """One UDP datagram and the metadata recorded when it arrived."""

    payload: bytes
    sender: str | None
    received_at: datetime


def _split_first_physical_line(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Return a first line, its CR/LF delimiter, and untouched continuation bytes."""
    for index, value in enumerate(data):
        if value == ord("\r"):
            delimiter_end = index + 2 if data[index + 1:index + 2] == b"\n" else index + 1
            return data[:index], data[index:delimiter_end], data[delimiter_end:]
        if value == ord("\n"):
            return data[:index], b"\n", data[index + 1:]
    return data, b"", b""


def _has_valid_rfc3164_day(match: re.Match[bytes]) -> bool:
    """Return whether an envelope's month and day form a possible RFC 3164 date."""
    return 1 <= int(match["day"]) <= _MONTH_DAYS[match["month"]]


def _severity_from_pri(value: bytes) -> bytes | None:
    """Return the standard lowercase facility.level for a valid PRI."""
    pri = int(value)
    if not 0 <= pri <= 191:
        return None
    return _SYSLOG_FACILITIES[pri // 8] + b"." + _SYSLOG_SEVERITIES[pri % 8]


def _collector_timestamp(received_at: datetime) -> bytes:
    """Format the host-local receipt time with milliseconds, truncated not rounded."""
    local_time = received_at.astimezone()
    return (
        local_time.strftime("%H:%M:%S.").encode()
        + f"{local_time.microsecond // 1000:03d}".encode()
    )


def _sender_ip(addr: object | None) -> str | None:
    """Return the source address from an asyncio datagram endpoint callback."""
    if not isinstance(addr, tuple) or not addr:
        return None
    return addr[0] if isinstance(addr[0], str) else None


def _format_capture_item(item: _CaptureItem) -> bytes:
    """Return an AudioCodes-style record or the untouched raw datagram.

    Only the first physical line is inspected.  This keeps SIP continuation
    bytes and all bytes after a recognized ATA header unchanged.
    """
    if item.sender is None:
        return item.payload

    first_line, delimiter, continuations = _split_first_physical_line(item.payload)
    match = _NAMED_ENVELOPE.fullmatch(first_line)
    if match is not None:
        if not _has_valid_rfc3164_day(match):
            return item.payload
        severity = match["facility"].lower() + b"." + match["level"].lower()
    else:
        match = _PRI_ENVELOPE.fullmatch(first_line)
        if match is None or not _has_valid_rfc3164_day(match):
            return item.payload
        severity = _severity_from_pri(match["pri"])
        if severity is None:
            return item.payload

    try:
        sender = item.sender.encode("ascii")
    except UnicodeEncodeError:
        return item.payload

    severity_field = severity.ljust(max(15, len(severity) + 1))
    header = (
        _collector_timestamp(item.received_at)
        + b"  "
        + sender
        + b"  "
        + severity_field
        + match["hostname"]
    )
    return header + match["message"] + delimiter + continuations


class SyslogReceiverError(Exception):
    """Base class for receiver lifecycle and persistence failures."""


def _capture_failure(
    operation: str,
    path: Path,
    error: OSError,
    *,
    destination: Path | None = None,
) -> SyslogReceiverError:
    """Describe only local operation/path/OS metadata, never captured contents."""
    location = f"'{path}'"
    if destination is not None:
        location += f" -> '{destination}'"
    codes = []
    if error.errno is not None:
        codes.append(f"errno={error.errno}")
    winerror = getattr(error, "winerror", None)
    if winerror is not None:
        codes.append(f"WinError={winerror}")
    diagnostics = f" ({', '.join(codes)})" if codes else ""
    reason = (error.strerror or str(error) or type(error).__name__).strip()
    failure = SyslogReceiverError(
        f"UDP syslog {operation} failed: {location}{diagnostics}: {reason}"
    )
    failure.__cause__ = error
    return failure


class SyslogReceiverOverflowError(SyslogReceiverError):
    """Raised when UDP receipt exceeds the configured bounded writer queue."""

    def __init__(
        self,
        *,
        queue_limit: int,
        received: int,
        accepted: int,
        persisted: int,
    ) -> None:
        self.queue_limit = queue_limit
        self.received = received
        self.accepted = accepted
        self.persisted = persisted
        super().__init__(
            "UDP syslog writer queue overflow "
            f"(limit={queue_limit}, received={received}, "
            f"accepted={accepted}, persisted={persisted})"
        )


class _SyslogProtocol(asyncio.DatagramProtocol):
    """Forward datagram callbacks to the owning receiver without awaiting."""

    def __init__(self, receiver: SyslogReceiver) -> None:
        self._receiver = receiver

    def datagram_received(self, data: bytes, addr: object) -> None:
        self._receiver._datagram_received(
            data,
            addr,
            received_at=datetime.now().astimezone(),
        )

    def error_received(self, exc: Exception) -> None:
        self._receiver._fail(SyslogReceiverError("UDP syslog receive error"))

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None and not self._receiver._stopping:
            error = SyslogReceiverError(
                "UDP syslog transport closed unexpectedly"
            )
            self._receiver._fail(error)


class SyslogReceiver:
    """Persist ATA UDP syslog datagrams to one capture file in receive order.

    Use the computer's ATA-assigned ``192.168.2.x`` address for a production
    ATA capture. The default ``0.0.0.0:514`` bind still listens on every local
    interface. Callers can use port ``0`` to obtain an ephemeral test endpoint.
    """

    def __init__(
        self,
        capture_path: str | Path,
        *,
        host: str = "0.0.0.0",
        port: int = 514,
        queue_limit: int = 1024,
        rotation_size: int | None = None,
        rotate: int = 0,
    ) -> None:
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be an integer from 0 through 65535")
        if not isinstance(queue_limit, int) or queue_limit < 1:
            raise ValueError("queue_limit must be a positive integer")
        if rotation_size is not None and (
            not isinstance(rotation_size, int) or rotation_size < 1
        ):
            raise ValueError("rotation_size must be a positive integer or None")
        if not isinstance(rotate, int) or rotate < 0:
            raise ValueError("rotate must be a non-negative integer")
        if rotate and rotation_size is None:
            raise ValueError("rotation_size is required when rotate is positive")

        self.capture_path = Path(capture_path)
        self.host = host
        self.port = port
        self.queue_limit = queue_limit
        self.rotation_size = rotation_size
        self.rotate = rotate
        self._queue: asyncio.Queue[_CaptureItem | object] = asyncio.Queue(
            maxsize=queue_limit
        )
        self._transport: asyncio.DatagramTransport | None = None
        self._writer_task: asyncio.Task[None] | None = None
        self._finish_task: asyncio.Task[None] | None = None
        self._closed = asyncio.Event()
        self._failure: SyslogReceiverError | None = None
        self._stopping = False
        self._started = False
        self._local_address: tuple[str, int] | None = None
        self.received = 0
        self.accepted = 0
        self.persisted = 0

    @property
    def local_address(self) -> tuple[str, int]:
        """Return the effective bound endpoint after :meth:`start`."""
        if self._local_address is None:
            raise RuntimeError("SyslogReceiver has not started")
        return self._local_address

    async def __aenter__(self) -> SyslogReceiver:
        """Start this receiver for use in an async context manager."""
        return await self.start()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: object,
    ) -> None:
        """Stop this receiver and flush already accepted datagrams."""
        await self.stop()

    async def start(self) -> SyslogReceiver:
        """Bind UDP and begin ordered capture-file persistence."""
        if self._started:
            return self
        if self._closed.is_set():
            raise RuntimeError("SyslogReceiver cannot be restarted after closing")

        try:
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _SyslogProtocol(self),
                local_addr=(self.host, self.port),
            )
        except BaseException:
            self._stopping = True
            self._closed.set()
            raise

        self._transport = transport
        address = transport.get_extra_info("sockname")
        if not isinstance(address, tuple) or len(address) < 2:
            await self.stop()
            raise SyslogReceiverError("UDP syslog bind did not report a socket address")
        self._local_address = (str(address[0]), int(address[1]))
        self._writer_task = asyncio.create_task(self._write_datagrams())
        self._started = True
        return self

    async def stop(self) -> None:
        """Stop input and complete persistence of datagrams already accepted."""
        if self._closed.is_set():
            return
        self._stopping = True
        if self._transport is not None:
            self._transport.close()
            self._transport = None

        await _settle_capture_task(self._begin_finish())

    async def wait_closed(self) -> None:
        """Wait for normal stop or raise the receiver's terminal failure."""
        await self._closed.wait()
        if self._failure is not None:
            raise self._failure

    def _datagram_received(
        self,
        data: bytes,
        addr: object | None = None,
        *,
        received_at: datetime | None = None,
    ) -> None:
        """Enqueue one received datagram without blocking the UDP callback."""
        if self._stopping:
            return
        self.received += 1
        item = _CaptureItem(
            payload=data,
            sender=_sender_ip(addr),
            received_at=received_at or datetime.now().astimezone(),
        )
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            self._fail(
                SyslogReceiverOverflowError(
                    queue_limit=self.queue_limit,
                    received=self.received,
                    accepted=self.accepted,
                    persisted=self.persisted,
                )
            )
            return
        self.accepted += 1

    async def _write_datagrams(self) -> None:
        """Write accepted datagrams in queue order until stopped or failed."""
        stream = None
        failure = None
        operation = "capture-file size check"
        try:
            current_bytes = self._existing_capture_size()
            operation = "capture-file open"
            stream = await aiofiles.open(self.capture_path, "ab")
            while True:
                item = await self._queue.get()
                try:
                    if item is _STOP:
                        return
                    assert isinstance(item, _CaptureItem)
                    contents = _format_capture_item(item)
                    record = contents if contents.endswith(b"\n") else contents + b"\n"
                    if self._should_rotate(current_bytes, len(record)):
                        operation = "capture-file flush"
                        await stream.flush()
                        operation = "capture-file close"
                        await stream.close()
                        stream = None
                        self._rotate_capture()
                        current_bytes = 0
                        operation = "active-capture reopen"
                        stream = await aiofiles.open(self.capture_path, "ab")
                    operation = "capture-file write"
                    await stream.write(record)
                    operation = "capture-file flush"
                    await stream.flush()
                    current_bytes += len(record)
                    self.persisted += 1
                finally:
                    self._queue.task_done()
        except SyslogReceiverError as error:
            failure = error
        except OSError as error:
            failure = _capture_failure(operation, self.capture_path, error)
        finally:
            if stream is not None and not stream.closed:
                try:
                    await stream.close()
                except OSError as error:
                    if failure is None:
                        failure = _capture_failure("capture-file close", self.capture_path, error)
            if failure is not None:
                self._fail(failure)

    def _existing_capture_size(self) -> int:
        """Return the active capture's size once when its writer starts."""
        try:
            return self.capture_path.stat().st_size
        except FileNotFoundError:
            return 0

    def _should_rotate(self, current_bytes: int, record_bytes: int) -> bool:
        """Return whether the next complete record requires active-file rotation."""
        return (
            self.rotate > 0
            and self.rotation_size is not None
            and current_bytes > 0
            and current_bytes + record_bytes > self.rotation_size
        )

    def _rotate_capture(self) -> None:
        """Archive the closed active capture and prune older rotation archives."""
        archive = self.capture_path.with_name(
            f"{self.capture_path.name}.{datetime.now().strftime('%Y%m%d%H%M%S')}"
        )
        try:
            _replace_capture(self.capture_path, archive)
        except OSError as error:
            raise _capture_failure(
                "archive rename", self.capture_path, error, destination=archive,
            ) from error
        try:
            archives = sorted(
                path
                for path in self.capture_path.parent.glob(f"{self.capture_path.name}.*")
                if path.name[len(self.capture_path.name) + 1 :].isdigit()
                and len(path.name) == len(self.capture_path.name) + 15
            )
        except OSError as error:
            raise _capture_failure("retention scan", self.capture_path.parent, error) from error
        for path in archives[: -self.rotate]:
            try:
                _unlink_archive(path)
            except OSError as error:
                raise _capture_failure("retention pruning", path, error) from error

    def _fail(self, error: SyslogReceiverError) -> None:
        """Stop input and complete this receiver with a terminal error."""
        if self._failure is not None:
            return
        self._failure = error
        self._stopping = True
        if self._transport is not None:
            self._transport.close()
            self._transport = None
        self._begin_finish()

    def _begin_finish(self) -> asyncio.Task[None]:
        """Normal Stop and terminal failure share one owned shutdown task."""
        if self._finish_task is None:
            self._finish_task = asyncio.create_task(self._finish_capture())
        return self._finish_task

    async def _finish_capture(self) -> None:
        """Drain when writable, but never wait to enqueue into a dead writer."""
        stopper: asyncio.Task[None] | None = None
        try:
            writer = self._writer_task
            if writer is not None:
                if not writer.done():
                    stopper = asyncio.create_task(self._queue.put(_STOP))
                    await asyncio.wait((writer, stopper), return_when=asyncio.FIRST_COMPLETED)
                    if not stopper.done():
                        stopper.cancel()
                    await asyncio.gather(stopper, return_exceptions=True)
                await writer
        finally:
            if stopper is not None:
                if not stopper.done():
                    stopper.cancel()
                await asyncio.gather(stopper, return_exceptions=True)
            # A fatal persistence error can leave accepted but unwritable
            # records. Release them without counting them as persisted.
            while True:
                try:
                    self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                self._queue.task_done()
            self._closed.set()


def _create_standalone_receiver() -> SyslogReceiver:
    """Construct the fixed-port receiver configured by this module's globals."""
    return SyslogReceiver(
        SYSLOG_PATH,
        port=514,
        rotation_size=SIZE * _DECIMAL_MEGABYTE,
        rotate=ROTATE,
    )


async def _run_standalone() -> None:
    """Run fixed-port capture until interrupted, then flush accepted datagrams."""
    SYSLOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    receiver = _create_standalone_receiver()
    await receiver.start()
    try:
        await asyncio.Future()
    finally:
        await receiver.stop()


def _main() -> None:
    """Run the standalone capture process."""
    try:
        asyncio.run(_run_standalone())
    except KeyboardInterrupt:
        pass


__all__ = [
    "SyslogReceiver",
    "SyslogReceiverError",
    "SyslogReceiverOverflowError",
]


if __name__ == "__main__":
    _main()
