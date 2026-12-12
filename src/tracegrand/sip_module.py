"""SIP recognition and multiline collection for the mixed event pipeline."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Literal

from ._sip_reconstruction import (
    _FIELD_START,
    _SIPWireBuilder,
    _URI,
    normalize_header_tail,
    normalize_sip_line,
    reconstruct_sip_wire as reconstruct_sip_wire,
)
from .event_modules import CaptureFragment, CollectorResult, IdleResult
from .events import SIPEvent


_SIP_FRAME = re.compile(
    r"\A(?:(?P<epoch>[0-9]{9,}\.[0-9]+)[ \t]+)?"
    r"SIPStack\((?P<stack>[0-9]+)\)::"
    r"(?P<action>snd_message|receiveMessage):"
    r"\((?P<length>[0-9]+)\)(?P<initial>.*)\Z"
)
_OUTBOUND_HINT = re.compile(
    r"SIPStack\((?P<stack>[0-9]+)\)::snd_message:\s*"
    r"Present IP Addr:\s*(?P<host>[^,\s]+),\s*port:\s*(?P<port>[0-9]+)",
    re.I,
)
_TARGET_HINT = re.compile(
    r"SIPTransaction::setTargetIPandPort,\s*host:\s*"
    r"(?P<host>[^,\s]+),\s*port:\s*(?P<port>[0-9]+)",
    re.I,
)
_INBOUND_HINT = re.compile(
    r"SIPStack\((?P<stack>[0-9]+)\)::isMessageFromAllowedProxy,\s*"
    r"fromHost\s*=\s*(?P<host>[^,\s]+),\s*fromPort\s*=\s*(?P<port>[0-9]+)",
    re.I,
)
_VIA_VALUE = re.compile(
    r"\ASIP/2\.0/(?P<proto>[A-Za-z]+)\s+"
    r"(?P<host>\[[^\]]+\]|[^:; \t]+)(?::(?P<port>[0-9]+))?",
    re.I,
)
_REQUEST_LINE = re.compile(
    r"\A(?P<method>[A-Za-z0-9.!%*_+`'~-]+)[ \t]+(?P<uri>\S+)[ \t]+SIP/2\.0\Z",
    re.I,
)
_RESPONSE_LINE = re.compile(
    r"\ASIP/2\.0[ \t]+(?P<code>[0-9]{3})(?:[ \t]+(?P<reason>.*))?\Z",
    re.I,
)
_CSEQ_METHOD = re.compile(r"\A[0-9]+[ \t]+(?P<method>\S+)[ \t]*\Z")
_EXPIRES_VALUE = re.compile(r"\A[0-9]+\Z")
_TRANSPORT_PARAMETER = re.compile(r"(?:\A|;)transport=(?P<proto>[^;>\s]+)", re.I)
_MAX_STACK_CONTEXT = 32

_Protocol = Literal["UDP", "TCP", "TLS"]
_PROTOCOLS: dict[str, _Protocol] = {
    "UDP": "UDP",
    "TCP": "TCP",
    "TLS": "TLS",
}


def _is_sip_start(chunk: str) -> bool:
    """Distinguish an actual request/status line from a framed continuation."""
    line = chunk.partition("\n")[0].lstrip().rstrip("\r")
    return bool(_REQUEST_LINE.fullmatch(line) or _RESPONSE_LINE.fullmatch(line))


@dataclass(frozen=True, slots=True)
class _Endpoint:
    host: str
    port: int


@dataclass(frozen=True, slots=True)
class _URIInfo:
    scheme: str
    user: str | None
    host: str
    port: int | None
    transport: str | None


@dataclass(frozen=True, slots=True)
class _MessageInfo:
    start_line: str
    headers: tuple[tuple[str, str], ...]

    @property
    def is_response(self) -> bool:
        return self.start_line.upper().startswith("SIP/")

    def values(self, *names: str) -> tuple[str, ...]:
        normalized = {name.lower() for name in names}
        return tuple(value for name, value in self.headers if name in normalized)


def _endpoint_from_match(match: re.Match[str]) -> _Endpoint:
    return _Endpoint(match["host"].strip("[]"), int(match["port"]))


def _remember(
    values: OrderedDict[str, _Endpoint], stack: str, endpoint: _Endpoint
) -> None:
    values[stack] = endpoint
    values.move_to_end(stack)
    if len(values) > _MAX_STACK_CONTEXT:
        values.popitem(last=False)


def _parse_uri(value: str) -> _URIInfo | None:
    match = _URI.search(value)
    if match is None:
        return None
    transport = _TRANSPORT_PARAMETER.search(match["params"])
    return _URIInfo(
        scheme=match["scheme"].lower(),
        user=match["user"] or None,
        host=match["host"].strip("[]"),
        port=int(match["port"]) if match["port"] else None,
        transport=transport["proto"].upper() if transport else None,
    )


def _parse_message(wire: str) -> _MessageInfo:
    head, _, _ = wire.partition("\r\n\r\n")
    lines = head.split("\r\n")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator:
            headers.append((name.lower(), value.strip()))
    return _MessageInfo(lines[0], tuple(headers))


def _protocol_from_name(value: str | None) -> _Protocol | None:
    if value is None:
        return None
    return _PROTOCOLS.get(value.upper())


def _default_port(proto: _Protocol) -> int:
    return 5061 if proto == "TLS" else 5060


def _endpoint_from_uri(uri: _URIInfo | None, proto: _Protocol) -> _Endpoint | None:
    if uri is None:
        return None
    return _Endpoint(uri.host, uri.port if uri.port is not None else _default_port(proto))


def _top_via(
    message: _MessageInfo,
) -> tuple[str | None, tuple[str, int | None] | None]:
    values = message.values("via", "v")
    if not values:
        return None, None
    match = _VIA_VALUE.match(values[0])
    if match is None:
        return None, None
    proto = match["proto"].upper()
    port = int(match["port"]) if match["port"] else None
    return proto, (match["host"].strip("[]"), port)


def _request_parts(message: _MessageInfo) -> tuple[str, str] | None:
    match = _REQUEST_LINE.fullmatch(message.start_line)
    if match is None:
        return None
    return match["method"].upper(), match["uri"]


def _request_uri(message: _MessageInfo) -> _URIInfo | None:
    parts = _request_parts(message)
    return _parse_uri(parts[1]) if parts else None


def _first_uri(message: _MessageInfo, *names: str) -> _URIInfo | None:
    for value in message.values(*names):
        if uri := _parse_uri(value):
            return uri
    return None


def _last_uri(message: _MessageInfo, *names: str) -> _URIInfo | None:
    values = message.values(*names)
    for value in reversed(values):
        if uri := _parse_uri(value):
            return uri
    return None


def _user_or_unknown(uri: _URIInfo | None) -> str:
    return uri.user if uri is not None and uri.user else "?"


def _response_status(message: _MessageInfo) -> str:
    match = _RESPONSE_LINE.fullmatch(message.start_line)
    if match is None:
        return "?"
    return f"{match['code']} {match['reason'] or '?'}"


def _cseq_method(message: _MessageInfo) -> str:
    values = message.values("cseq")
    if not values:
        return "?"
    match = _CSEQ_METHOD.fullmatch(values[0])
    return match["method"].upper() if match is not None else "?"


def _expires_or_unknown(message: _MessageInfo) -> str:
    values = message.values("expires")
    if not values or _EXPIRES_VALUE.fullmatch(values[0]) is None:
        return "?"
    return values[0]


def _description(message: _MessageInfo) -> str:
    if message.is_response:
        return f"{_response_status(message)} ({_cseq_method(message)})"

    parts = _request_parts(message)
    if parts is None:
        return "? ?"
    method, request_uri = parts
    if method == "INVITE":
        return (
            f"INVITE U:{_user_or_unknown(_parse_uri(request_uri))} "
            f"F:{_user_or_unknown(_first_uri(message, 'from', 'f'))} "
            f"T:{_user_or_unknown(_first_uri(message, 'to', 't'))}"
        )
    if method == "REGISTER":
        return (
            f"REGISTER F:{_user_or_unknown(_first_uri(message, 'from', 'f'))} "
            f"Exp:{_expires_or_unknown(message)}"
        )
    return f"{method} {request_uri}"


def _resolve_protocol(message: _MessageInfo) -> _Protocol | None:
    via_proto, _ = _top_via(message)
    if via_proto is not None:
        return _protocol_from_name(via_proto)

    uris = [_request_uri(message)]
    uris.extend(_parse_uri(value) for _, value in message.headers)
    for uri in uris:
        if uri is not None and uri.transport is not None:
            return _protocol_from_name(uri.transport)
    if any(uri is not None and uri.scheme == "sips" for uri in uris):
        return "TLS"
    return None


class _EndpointContext:
    """Bounded per-stack SIP endpoint hints observed while the router is idle."""

    def __init__(self) -> None:
        self.outbound_targets: OrderedDict[str, _Endpoint] = OrderedDict()
        self.local_endpoints: OrderedDict[str, _Endpoint] = OrderedDict()
        self._last_target: _Endpoint | None = None

    def observe(self, fragment: CaptureFragment) -> None:
        if (
            fragment.ts is None
            and (
                fragment.header is None
                or (
                    fragment.header.rfc3164_ts is None
                    and fragment.header.collector_ts is None
                )
            )
        ):
            return
        if match := _OUTBOUND_HINT.search(fragment.payload):
            endpoint = _endpoint_from_match(match)
            _remember(self.outbound_targets, match["stack"], endpoint)
            self._last_target = endpoint
        elif match := _TARGET_HINT.search(fragment.payload):
            self._last_target = _endpoint_from_match(match)

    def target(self, stack: str) -> _Endpoint | None:
        return self.outbound_targets.get(stack) or self._last_target

    def local(self, stack: str) -> _Endpoint | None:
        return self.local_endpoints.get(stack)

    def remember_local(self, stack: str, endpoint: _Endpoint) -> None:
        if endpoint.host != "0.0.0.0":
            _remember(self.local_endpoints, stack, endpoint)

    def inbound_hint(
        self, fragment: CaptureFragment, stack: str
    ) -> _Endpoint | None:
        match = _INBOUND_HINT.search(fragment.payload)
        if match is None or match["stack"] != stack:
            return None
        return _endpoint_from_match(match)


@dataclass(slots=True)
class SIPCollector:
    """Collect attributed logical lines without interpreting header grammars."""

    dir: Literal["in", "out"]
    stack: str
    declared_length: int
    ts: datetime
    _tag: str
    _device_id: str
    chunks: list[str] = field(default_factory=list)
    _module: SIPModule | None = None
    repeated_frame: bool = False
    complete: bool = False
    _sender: str | None = None
    _escaped_newline: bool = False
    _undecided: bool = False
    _foreign_run: bool = False
    _next_tail_sequence: int | None = field(default=None, init=False, repr=False)
    _rejected: bool = field(default=False, init=False, repr=False)
    _wire: _SIPWireBuilder = field(
        default_factory=_SIPWireBuilder,
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        for chunk in self.chunks:
            self._wire.append(chunk)
        self._update_complete()

    def feed(self, fragment: CaptureFragment) -> CollectorResult:
        """Append owned bytes, bypass framed gaps, or finalize/replay a boundary."""
        if self._rejected:
            return CollectorResult.abandon(replay=True)
        same_source = self._same_source(fragment)
        # An unheaded diagnostic can quote a logger prefix without owning it.
        frame = _SIP_FRAME.fullmatch(fragment.payload) if fragment.header is not None else None
        if self.complete:
            boundary = fragment if same_source else None
            return self._complete(replay=True, boundary=boundary)

        if frame is not None:
            if self._matches_frame(fragment, frame):
                self.repeated_frame = True
                self._undecided = False
                self._foreign_run = False
                if not self._append_framed(frame["initial"], fragment.sequence):
                    return self._reject()
                return CollectorResult.keep()
            return self._reject()

        if self.repeated_frame:
            return self._raw_tail_or_bypass(fragment)

        if fragment.header is not None and not same_source:
            if self._undecided:
                self._foreign_run = True
                return CollectorResult.bypass()
            return self._complete(replay=True, boundary=None)

        if self._undecided and self._foreign_run:
            # Until explicit framing resumes, raw tails have no SIP ownership.
            return CollectorResult.bypass()

        if fragment.ts is not None:
            return self._complete(replay=True, boundary=fragment)

        if self._undecided and not fragment.payload.strip():
            return CollectorResult.keep()

        self._undecided = False
        if not self._append_chunk(fragment.payload):
            return self._complete(replay=True, boundary=fragment)
        return CollectorResult.keep()

    def _same_source(self, fragment: CaptureFragment) -> bool:
        header = fragment.header
        return (
            header is not None
            and header.tag == self._tag
            and header.device_id == self._device_id
            and (self._sender is None or header.sender == self._sender)
        )

    def _matches_frame(self, fragment: CaptureFragment, frame: re.Match[str]) -> bool:
        """Apply the same explicit ownership checks to every framed fragment."""
        return (
            frame["epoch"] is None
            and fragment.ts is None
            and self._same_source(fragment)
            and frame["stack"] == self.stack
            and frame["action"] == self._action
            and int(frame["length"]) == self.declared_length
            and fragment.header is not None
            and fragment.header.escaped_newline == self._escaped_newline
            and not _is_sip_start(frame["initial"])
        )

    @property
    def _action(self) -> str:
        """Return the ATA logger action that matches this collector direction."""
        return "snd_message" if self.dir == "out" else "receiveMessage"

    def _update_complete(self) -> None:
        """Require both byte declarations on the repeated-frame path."""
        self.complete = (
            not self._rejected
            and self._wire.byte_length == self.declared_length
            and (
                not self.repeated_frame
                or (
                    self._wire.content_length is not None
                    and self._wire.body_length == self._wire.content_length
                )
            )
        )

    def _append_chunk(self, chunk: str) -> bool:
        """Preserve the separate legacy contiguous-dump normalization."""
        if not chunk.strip():
            return self._wire.byte_length <= self.declared_length
        self.chunks.append(chunk)
        self._wire.append(chunk)
        self._update_complete()
        return self._wire.byte_length <= self.declared_length

    def _append_framed(self, chunk: str, sequence: int) -> bool:
        """Assign an explicit logical role before storing matching frame bytes."""
        expected, self._next_tail_sequence = self._next_tail_sequence, None
        if not chunk.strip(" \t"):
            return True
        line = normalize_sip_line(chunk)
        if line is None or _is_sip_start(line):
            return False
        size = len(line.encode("utf-8"))
        if self._wire.in_body or self._wire.length_fields:
            length = self._wire.content_length
            # The last logical length field remains extendable by raw tails
            # until this first framed body line settles its value. Intact
            # bodies (e.g. NOTIFY message-summary text) can themselves begin
            # with field-like text; only another length marker is a duplicate.
            field = _FIELD_START.match(line)
            duplicate = (
                not self._wire.in_body and field is not None
                and field["name"].lower() in ("content-length", "l")
            )
            if length is None or duplicate:
                return False
            if (
                self._wire.byte_length + size + 2 > self.declared_length
                or self._wire.body_length + size + 2 > length
            ):
                return False
            self._wire.append_body_line(line)
        elif _FIELD_START.match(line):
            if self._wire.byte_length + size + 2 > self.declared_length:
                return False
            self._wire.append_header(line)
            self._next_tail_sequence = sequence + 1
        else:
            if (
                expected != sequence or len(self._wire.headers) < 2
                or not self._wire.append_header_tail(line, limit=self.declared_length)
            ):
                return False
            self._next_tail_sequence = sequence + 1
        self.chunks.append(chunk)
        self._update_complete()
        return True

    def _raw_tail_or_bypass(self, fragment: CaptureFragment) -> CollectorResult:
        """Admit only the adjacent attributed record; any interruption disarms it."""
        expected, self._next_tail_sequence = self._next_tail_sequence, None
        if (
            expected == fragment.sequence and self._same_source(fragment)
            and fragment.ts is None and fragment.header is not None
            and fragment.header.escaped_newline == self._escaped_newline
            and not self._wire.in_body and len(self._wire.headers) > 1
        ):
            line = normalize_header_tail(fragment.payload)
            if line is not None and not _is_sip_start(line):
                if not self._wire.append_header_tail(line, limit=self.declared_length):
                    return self._reject()
                self.chunks.append(line)
                self._next_tail_sequence = fragment.sequence + 1
                self._update_complete()
                return CollectorResult.keep()
        return CollectorResult.bypass()

    def _reject(self) -> CollectorResult:
        self._rejected = True
        self._next_tail_sequence = None
        self._update_complete()
        return CollectorResult.abandon(replay=True)

    def _complete(
        self, *, replay: bool, boundary: CaptureFragment | None
    ) -> CollectorResult:
        event = (
            self._module._event_for(self, boundary)
            if self._module is not None
            else None
        )
        if event is None:
            return CollectorResult.abandon(replay=replay)
        return CollectorResult.emit(event, replay=replay)

    def finish(self) -> SIPEvent | None:
        """Return only a complete, length-valid event at finite EOF."""
        return self._module._event_for(self, None) if self._module is not None else None


class SIPModule:
    """Claim only length-declaring Grandstream SIP send/receive records."""

    def __init__(self) -> None:
        self._context = _EndpointContext()

    def accept(self, fragment: CaptureFragment) -> IdleResult:
        self._context.observe(fragment)
        if fragment.header is None:
            return None

        match = _SIP_FRAME.fullmatch(fragment.payload)
        if match is None or not _is_sip_start(match["initial"]):
            return None

        if match["epoch"] is not None:
            if fragment.ts is None:
                return None
            timestamp = fragment.ts
            repeated_frame = False
        else:
            timestamp = fragment.header.rfc3164_ts or fragment.header.collector_ts
            if timestamp is None:
                return None
            repeated_frame = fragment.header.rfc3164_ts is not None
        collector = SIPCollector(
            dir="out" if match["action"] == "snd_message" else "in",
            stack=match["stack"],
            declared_length=int(match["length"]),
            ts=timestamp,
            _tag=fragment.header.tag,
            _device_id=fragment.header.device_id,
            _module=self,
            chunks=[match["initial"]],
            repeated_frame=repeated_frame,
            _sender=fragment.header.sender,
            _escaped_newline=fragment.header.escaped_newline,
            _undecided=match["epoch"] is None and not repeated_frame,
        )
        return collector

    def _event_for(
        self,
        collector: SIPCollector,
        boundary: CaptureFragment | None,
    ) -> SIPEvent | None:
        collector._update_complete()
        if not collector.complete:
            return None
        wire = collector._wire.wire()
        if wire is None or len(wire.encode("utf-8")) != collector.declared_length:
            return None

        message = _parse_message(wire)
        proto = _resolve_protocol(message)
        if proto is None:
            return None

        _, via_details = _top_via(message)
        via = (
            _Endpoint(
                via_details[0],
                via_details[1] if via_details[1] is not None else _default_port(proto),
            )
            if via_details is not None
            else None
        )

        request_uri = _request_uri(message)
        to_uri = _first_uri(message, "to", "t")
        contact_uri = _first_uri(message, "contact", "m")
        route_uri = _last_uri(message, "record-route")
        request_endpoint = _endpoint_from_uri(request_uri, proto)
        to_endpoint = _endpoint_from_uri(to_uri, proto)
        contact_endpoint = _endpoint_from_uri(contact_uri, proto)
        route_endpoint = _endpoint_from_uri(route_uri, proto)
        inbound_hint = (
            self._context.inbound_hint(boundary, collector.stack)
            if boundary is not None
            else None
        )
        fallback = _Endpoint("0.0.0.0", _default_port(proto))
        local = self._context.local(collector.stack)

        if collector.dir == "out" and not message.is_response:
            source = via or contact_endpoint or local or fallback
            if contact_endpoint is not None and via is not None:
                source = _Endpoint(via.host, contact_endpoint.port)
            destination = (
                self._context.target(collector.stack)
                or request_endpoint
                or to_endpoint
                or fallback
            )
            self._context.remember_local(collector.stack, source)
        elif collector.dir == "out":
            source = contact_endpoint or local or fallback
            destination = via or to_endpoint or fallback
            self._context.remember_local(collector.stack, source)
        elif message.is_response:
            source = inbound_hint or route_endpoint or contact_endpoint or to_endpoint or fallback
            destination = via or local or fallback
            self._context.remember_local(collector.stack, destination)
        else:
            source = inbound_hint or via or route_endpoint or contact_endpoint or fallback
            destination = request_endpoint or to_endpoint or local or fallback
            self._context.remember_local(collector.stack, destination)

        return SIPEvent(
            dir=collector.dir,
            src=source.host,
            src_port=source.port,
            dst=destination.host,
            dst_port=destination.port,
            proto=proto,
            body=wire,
            descr=_description(message),
            ts=collector.ts,
        )
