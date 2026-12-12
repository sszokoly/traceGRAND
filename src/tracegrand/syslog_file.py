"""Asynchronously read single-line FXS events from Grandstream syslog files.

The module decodes device epochs only from complete capture records.  Device
epochs must be non-negative decimal seconds with at least nine integer digits,
one to six fractional digits, and horizontal whitespace following them.
Malformed, out-of-range, and sub-microsecond values are rejected rather than
rounded or inferred from collector time.
"""

from collections.abc import AsyncGenerator, AsyncIterator, Iterable
from contextlib import AsyncExitStack, aclosing, asynccontextmanager
import asyncio
from datetime import UTC, datetime, timedelta
import os
import re
from typing import Any

import aiofiles

from .event_catalog import EVENT_CATALOG
from .event_modules import (
    ActiveCollector,
    CaptureFragment,
    CaptureHeader,
    EventModule,
    EventModuleFactory,
    HeaderObserver,
)
from .events import TraceEvent
from .syslog_receiver import (
    _WINDOWS,
    _settle_capture_task as _settle_follow_task,
    _windows_read_opener,
)


_DEVICE_EPOCH = re.compile(
    r"\A(?P<seconds>[0-9]{9,})\.(?P<fraction>[0-9]+)[ \t]+"
)
_CAPTURE_HEADER = re.compile(
    r"\A"
    r"(?P<collector_time>\d{2}:\d{2}:\d{2}\.\d+)"
    r"[ \t]+(?P<sender>\S+)"
    r"[ \t]+(?P<severity>\S+)"
    r"[ \t]+(?P<device>\S+)"
    r"[ \t]+\[(?P<device_id>[^\]\r\n]*)\]"
    r"[ \t]+\[(?P<firmware>[^\]\r\n]*)\]"
    r"[ \t]+(?P<tag>GS_[A-Za-z0-9_]+):"
    r"[ \t]+(?:USER\.\w+[ \t]+)?(?P<payload>[^\r\n]*)"
    r"\Z"
)
_RFC3164_CAPTURE_HEADER = re.compile(
    r"\A"
    r"<[0-9]{1,3}>"
    r"(?P<collector_time>[A-Z][a-z]{2}[ \t]+[0-9]{1,2}[ \t]+"
    r"\d{2}:\d{2}:\d{2})"
    r"[ \t]+(?P<sender>\S+)"
    r"[ \t]+(?P<severity>\S+)"
    r"[ \t]+(?P<device>\S+)"
    r"[ \t]+\[(?P<device_id>[^\]\r\n]*)\]"
    r"[ \t]+\[(?P<firmware>[^\]\r\n]*)\]"
    r"[ \t]+(?P<tag>GS_[A-Za-z0-9_]+):"
    r"[ \t]+(?:USER\.\w+[ \t]+)?(?P<payload>[^\r\n]*)"
    r"\Z"
)
_RFC3164_DEBUG_CAPTURE_HEADER = re.compile(
    r"\A"
    r"<(?P<pri>[0-9]{1,3})>"
    r"(?P<collector_time>[A-Z][a-z]{2}[ \t]+[0-9]{1,2}[ \t]+"
    r"\d{2}:\d{2}:\d{2})"
    r"[ \t]+(?P<sender>\S+)"
    r"[ \t]+\[(?P<device_id>[^\]\r\n]*)\]"
    r"[ \t]+\[(?P<firmware>[^\]\r\n]*)\]"
    r"[ \t]+(?P<tag>GS_[A-Za-z0-9_]+):"
    r"[ \t]+(?P<payload>[^\r\n]*)"
    r"\Z"
)
_UTC_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_READ_SIZE = 64 * 1024
_FOLLOW_INTERVAL = 0.1
_SYSLOG_FACILITIES = (
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "audit",
    "alert",
    "clock",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
)
_SYSLOG_SEVERITIES = (
    "emerg",
    "alert",
    "crit",
    "err",
    "warning",
    "notice",
    "info",
    "debug",
)

__all__ = ["iter_syslog_events"]


def _decode_device_epoch(payload: str) -> datetime | None:
    """Return the exact aware UTC datetime in a leading device epoch.

    A valid epoch has one to six fractional digits.  Values requiring
    sub-microsecond precision, malformed text, and values outside
    :class:`datetime`'s range return ``None``.  No other timestamp source is
    consulted.
    """
    match = _DEVICE_EPOCH.match(payload)
    if match is None:
        return None

    fraction = match["fraction"]
    if len(fraction) > 6:
        return None

    try:
        seconds = int(match["seconds"])
        microseconds = int(fraction.ljust(6, "0"))
        return _UTC_EPOCH + timedelta(seconds=seconds, microseconds=microseconds)
    except (OverflowError, ValueError):
        return None


def _decode_rfc3164_timestamp(
    value: str,
    *,
    now: datetime | None = None,
) -> datetime | None:
    """Infer an aware host-local timestamp from an RFC 3164 date and time."""
    current = now if now is not None else datetime.now().astimezone()
    try:
        parsed = datetime.strptime(
            f"{current.year} {value}",
            "%Y %b %d %H:%M:%S",
        )
        return parsed.astimezone()
    except ValueError:
        return None


def _decode_collector_timestamp(
    value: str,
    *,
    now: datetime | None = None,
) -> datetime | None:
    """Infer an aware local timestamp from a collector time of day.

    Collector-style records have no date, so their timestamp uses the
    host's current local date. Device epochs remain the authoritative source
    when present in the payload.
    """
    current = now if now is not None else datetime.now().astimezone()
    current = current.astimezone()
    try:
        parsed = datetime.strptime(value, "%H:%M:%S.%f")
        return current.replace(
            hour=parsed.hour,
            minute=parsed.minute,
            second=parsed.second,
            microsecond=parsed.microsecond,
        )
    except ValueError:
        return None


def _severity_from_pri(value: str) -> str | None:
    """Return a facility.severity name for one valid RFC 3164 PRI."""
    try:
        pri = int(value)
    except ValueError:
        return None
    if not 0 <= pri <= 191:
        return None
    return f"{_SYSLOG_FACILITIES[pri // 8]}.{_SYSLOG_SEVERITIES[pri % 8]}"


def _decode_capture_line(line: str) -> dict[str, object] | None:
    """Decode one complete capture line without joining continuation fragments.

    The capture header supplies routing metadata only.  The returned mapping
    preserves its epoch-prefixed payload and component tag, while ``ts`` comes
    exclusively from the payload's device epoch.  Unsupported headers,
    unheaded continuations, and invalid epochs return ``None``.
    """
    if not isinstance(line, str):
        return None

    match = _capture_header_match(line)
    if match is None:
        return None

    payload = _capture_payload(match)
    timestamp = _decode_device_epoch(payload)
    if timestamp is None:
        return None

    return {"payload": payload, "tag": match["tag"], "ts": timestamp}


def _decode_capture_fragment(line: str, *, sequence: int) -> CaptureFragment:
    """Normalize one physical line without selecting an event family.

    Header-bearing records stay available even when their payload has no valid
    device epoch. Lines without a supported capture header are represented as
    unheaded continuations, rather than being discarded.
    """
    if not isinstance(line, str):
        raise TypeError("line must be a str")
    if not isinstance(sequence, int) or sequence < 0:
        raise ValueError("sequence must be a non-negative int")

    match = _capture_header_match(line)
    if match is None:
        return CaptureFragment(sequence, line, None, None)

    payload = _capture_payload(match)
    header = _capture_header_from_match(match)
    return CaptureFragment(
        sequence=sequence,
        payload=payload,
        header=header,
        ts=_decode_device_epoch(payload),
    )


def _capture_header_match(line: str) -> re.Match[str] | None:
    """Match either the legacy collector header or ATA RFC 3164 envelope."""
    for matcher in (
        _CAPTURE_HEADER,
        _RFC3164_CAPTURE_HEADER,
        _RFC3164_DEBUG_CAPTURE_HEADER,
    ):
        match = matcher.fullmatch(line)
        if match is None:
            continue
        if matcher is _RFC3164_DEBUG_CAPTURE_HEADER:
            if _severity_from_pri(match["pri"]) is None:
                return None
        return match
    return None


def _has_exported_newline(match: re.Match[str]) -> bool:
    """Recognize the AudioCodes viewer's collector-record terminator only."""
    return match.re is _CAPTURE_HEADER and match["payload"].endswith(r"\n")


def _capture_payload(match: re.Match[str]) -> str:
    # This is record framing, not a general escape codec: SIP quoted strings
    # and other interior backslashes must remain byte-for-byte literal.
    payload = match["payload"]
    return payload[:-2] if _has_exported_newline(match) else payload


def _capture_header_from_match(match: re.Match[str]) -> CaptureHeader:
    """Normalize supported capture headers to one metadata representation."""
    if match.re is _RFC3164_DEBUG_CAPTURE_HEADER:
        severity = _severity_from_pri(match["pri"])
        assert severity is not None
        return CaptureHeader(
            sender=match["sender"],
            severity=severity,
            device=match["sender"],
            device_id=match["device_id"],
            firmware=match["firmware"],
            tag=match["tag"],
            rfc3164_ts=_decode_rfc3164_timestamp(match["collector_time"]),
        )
    return CaptureHeader(
        sender=match["sender"],
        severity=match["severity"],
        device=match["device"],
        device_id=match["device_id"],
        firmware=match["firmware"],
        tag=match["tag"],
        collector_ts=_collector_timestamp_from_match(match),
        escaped_newline=_has_exported_newline(match),
    )


def _collector_timestamp_from_match(match: re.Match[str]) -> datetime | None:
    """Return the inferred header timestamp for collector-style records."""
    if match.re is _CAPTURE_HEADER:
        return _decode_collector_timestamp(match["collector_time"])
    return None


async def _iter_capture_fragments(
    lines: AsyncIterator[str],
    *,
    on_header: HeaderObserver | None = None,
) -> AsyncGenerator[CaptureFragment, None]:
    """Observe each immutable physical header once, before routing or replay."""
    async for sequence, line in _aenumerate(lines):
        fragment = _decode_capture_fragment(line, sequence=sequence)
        if on_header is not None and fragment.header is not None:
            on_header(fragment.header)
        yield fragment


async def _aenumerate(
    values: AsyncIterator[str],
) -> AsyncGenerator[tuple[int, str], None]:
    """Asynchronously enumerate values without materializing the source."""
    sequence = 0
    async for value in values:
        yield sequence, value
        sequence += 1


DEFAULT_MODULES: tuple[EventModuleFactory, ...] = EVENT_CATALOG.factories


async def _iter_routed_events(
    fragments: AsyncIterator[CaptureFragment],
    modules: Iterable[EventModule],
) -> AsyncGenerator[TraceEvent, None]:
    """Route owned fragments exclusively, with opt-in bypass to other modules."""
    module_instances = tuple(modules)
    active: ActiveCollector | None = None
    owner: EventModule | None = None

    try:
        async for fragment in fragments:
            excluded: EventModule | None = None
            if active is not None:
                result = active.feed(fragment)
                if not result.active:
                    active = None
                    owner = None
                if result.event is not None:
                    yield result.event
                if result.active:
                    if not result.passthrough:
                        continue
                    excluded = owner
                elif not result.replay:
                    continue

            for module in module_instances:
                if module is excluded:
                    continue
                outcome = module.accept(fragment)
                if outcome is None:
                    continue
                if isinstance(outcome, ActiveCollector):
                    previous = active
                    active, owner = outcome, module
                    if previous is not None:
                        final_event = previous.finish()
                        if final_event is not None:
                            yield final_event
                    break
                if isinstance(outcome, TraceEvent):
                    yield outcome
                    break
                raise TypeError(
                    "EventModule.accept() must return an event, collector, or None"
                )
    except BaseException:
        if active is not None:
            closing, active = active, None
            closing.finish()
        raise
    else:
        if active is not None:
            closing, active = active, None
            final_event = closing.finish()
            if final_event is not None:
                yield final_event


def _split_complete_physical_lines(
    pending: bytes, chunk: bytes
) -> tuple[list[bytes], bytes]:
    """Return LF-delimited lines without terminal CR framing and a pending suffix."""
    parts = (pending + chunk).split(b"\n")
    pending = parts.pop()
    return [line.rstrip(b"\r") for line in parts], pending


async def _iter_finite_lines(
    path: str | os.PathLike[str],
) -> AsyncGenerator[str, None]:
    """Yield physical lines from byte zero through the first EOF.

    The file is opened only when iteration starts.  Reads have a fixed maximum
    size, and a final unterminated suffix is yielded once at EOF.
    """
    pending = b""
    async with aiofiles.open(path, "rb") as stream:
        while chunk := await stream.read(_READ_SIZE):
            complete_lines, pending = _split_complete_physical_lines(pending, chunk)
            for line in complete_lines:
                yield line.decode("utf-8", errors="replace")

        if pending:
            yield pending.decode("utf-8", errors="replace")


@asynccontextmanager
async def _windows_follow_capture(
    path: str | os.PathLike[str],
) -> AsyncGenerator[Any, None]:
    """Own a delete-sharing stream, including an open that outlives cancellation."""
    context = aiofiles.open(path, "rb", opener=_windows_read_opener)
    opening = asyncio.create_task(context.__aenter__())
    try:
        stream = await _settle_follow_task(opening)
    except asyncio.CancelledError:
        if not opening.cancelled() and opening.exception() is None:
            try:
                await _settle_follow_task(asyncio.create_task(context.__aexit__(None, None, None)))
            except (OSError, asyncio.CancelledError):
                pass
        raise
    try:
        yield stream
    except BaseException as error:
        try:
            await _settle_follow_task(
                asyncio.create_task(context.__aexit__(type(error), error, error.__traceback__))
            )
        except (OSError, asyncio.CancelledError):
            pass
        raise
    else:
        await _settle_follow_task(asyncio.create_task(context.__aexit__(None, None, None)))


async def _iter_follow_lines(
    path: str | os.PathLike[str],
    *,
    ready: asyncio.Event | None = None,
) -> AsyncGenerator[str, None]:
    """Yield newly appended physical lines, reopening after active-file rotation.

    The initial boundary is the end position obtained when iteration first
    advances.  A preexisting unterminated line is discarded through its next
    newline; newly appended incomplete lines remain pending across temporary EOF.
    At EOF, a replacement active file is identified by its filesystem identity
    and is reopened from byte zero without resetting pending parser state.
    """
    pending = b""
    initial_open = True
    while True:
        replacement_detected = False
        async with AsyncExitStack() as stack:
            while True:
                try:
                    context = (
                        _windows_follow_capture(path) if _WINDOWS else aiofiles.open(path, "rb")
                    )
                    stream = await stack.enter_async_context(context)
                except FileNotFoundError:
                    if initial_open:
                        raise
                    # Another rotation can race the replacement open after stat.
                    await asyncio.sleep(_FOLLOW_INTERVAL)
                else:
                    break
            stream_identity = _stream_identity(stream)
            discard_startup_fragment = False
            if initial_open:
                initial_end = await stream.seek(0, os.SEEK_END)
                if initial_end:
                    await stream.seek(initial_end - 1)
                    discard_startup_fragment = await stream.read(1) != b"\n"
                    await stream.seek(initial_end)
                initial_open = False
                if ready is not None:
                    ready.set()

            while True:
                chunk = await stream.read(_READ_SIZE)
                if not chunk:
                    path_identity = _path_identity(path)
                    if (
                        stream_identity is not None
                        and path_identity is not None
                        and path_identity != stream_identity
                    ):
                        replacement_detected = True
                        break
                    await asyncio.sleep(_FOLLOW_INTERVAL)
                    continue

                complete_lines, pending = _split_complete_physical_lines(pending, chunk)
                for line in complete_lines:
                    if discard_startup_fragment:
                        discard_startup_fragment = False
                        continue
                    yield line.decode("utf-8", errors="replace")

        if not replacement_detected:
            return


def _stream_identity(stream: object) -> tuple[int, int] | None:
    """Return an open stream's device and inode when it exposes a descriptor."""
    try:
        status = os.fstat(stream.fileno())  # type: ignore[attr-defined]
    except (AttributeError, OSError, ValueError):
        return None
    return status.st_dev, status.st_ino


def _path_identity(path: str | os.PathLike[str]) -> tuple[int, int] | None:
    """Return a path's device and inode, tolerating a rename/recreate gap."""
    try:
        status = os.stat(path)
    except FileNotFoundError:
        return None
    return status.st_dev, status.st_ino


async def iter_syslog_events(
    path: str | os.PathLike[str],
    *,
    follow: bool,
    modules: Iterable[EventModuleFactory] | None = None,
    ready: asyncio.Event | None = None,
    on_header: HeaderObserver | None = None,
) -> AsyncGenerator[TraceEvent, None]:
    """Yield mixed events lazily from one capture pass.

    ``follow=False`` reads from byte zero through the first EOF.  ``follow=True``
    establishes the initial EOF only when the iterator is first advanced, then
    yields complete lines appended to that one open file.  Consumers that stop
    a following iterator early should close it explicitly, for example with
    :class:`contextlib.aclosing`.

    Factories create ordered modules for this invocation. Callers own task
    scheduling. The iterator opens no file and starts no task until iteration
    begins. File errors and cancellation propagate to the caller.
    In follow mode, ``ready`` is set after the initial EOF boundary is saved,
    allowing a producer to start without racing the follower's startup seek.

    Optional ``on_header`` observes immutable metadata once per recognized
    physical record, before event routing (including ignored diagnostics).
    It must be synchronous and must not mutate parser state. It creates no
    events, does not depend on event admission, and is not repeated on router
    replay. Observer errors propagate through the usual reader cleanup.
    """
    if not isinstance(follow, bool):
        raise TypeError("follow must be a bool")

    lines = _iter_follow_lines(path, ready=ready) if follow else _iter_finite_lines(path)
    factories = DEFAULT_MODULES if modules is None else tuple(modules)
    try:
        instances = tuple(factory() for factory in factories)
        async with (
            aclosing(_iter_capture_fragments(lines, on_header=on_header)) as fragments,
            aclosing(_iter_routed_events(fragments, instances)) as routed,
        ):
            async for event in routed:
                yield event
    finally:
        await lines.aclose()
