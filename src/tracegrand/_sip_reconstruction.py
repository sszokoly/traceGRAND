"""Private text-only SIP wire construction and generic record-shape checks.

Capture ownership, physical adjacency, and event routing belong to the SIP
collector. These helpers neither read files nor interpret capture metadata.
``reconstruct_sip_wire`` remains importable from ``tracegrand.sip_module``.
"""

import re


_HEADER_START = re.compile(r"\A(?:[A-Za-z][A-Za-z0-9.-]*|[a-z]):")
_FIELD_START = re.compile(r"\A(?P<name>[A-Za-z0-9.!%*_+`'~-]+)[ \t]*:")
_CONTENT_LENGTH = re.compile(r"\A(?:Content-Length|l)\s*:\s*(?P<length>[0-9]+)\s*\Z", re.I)
_FINAL_CONTENT_LENGTH = re.compile(
    r"\A(?:Content-Length|l)[ \t]*:[ \t]*(?P<length>[0-9]+)[ \t]*\Z", re.I,
)
_EPOCH_PREFIX = re.compile(r"\A[0-9]{9,}\.[0-9]+[ \t]+")
_MODULE_PREFIX = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*(?:\([^()\r\n]*\))?::")
_URI = re.compile(
    r"(?P<scheme>sips?):(?:(?P<user>[^@;>\s]*)@)?"
    r"(?P<host>\[[^\]]+\]|[^:;>\s]+)"
    r"(?::(?P<port>[0-9]+))?(?P<params>(?:;[^>\s]*)*)",
    re.I,
)


def normalize_sip_line(chunk: str) -> str | None:
    """Validate one record before trimming; logger text cannot supply wire bytes."""
    if any(not char.isprintable() and char != "\t" for char in chunk):
        return None
    line = chunk.lstrip().rstrip("\r")
    if (
        not line
        or _EPOCH_PREFIX.match(line)
        or _MODULE_PREFIX.match(line)
    ):
        return None
    return line


def normalize_header_tail(chunk: str) -> str | None:
    """Exclude ambiguous standalone-looking fields without a header-name list."""
    line = normalize_sip_line(chunk)
    if line is not None:
        field = _FIELD_START.match(line)
        if field is None or not line[field.end():].startswith((" ", "\t")):
            return line
    return None


class _SIPWireBuilder:
    """Count canonical text bytes while preserving caller-supplied line roles.

    Explicit operations never infer a new field from a header tail's text.
    ``append`` retains the legacy content-only normalization for library callers.
    Capture attribution, adjacency, and completion policy belong to the collector.
    """

    def __init__(self) -> None:
        self.headers: list[str] = []
        self.body: list[str] = []
        self.in_body = False
        self.byte_length = 0
        self.body_length = 0
        self.length_fields = 0
        self._last_length_field = False

    @property
    def content_length(self) -> int | None:
        """Read the sole final logical length field, possibly still extendable."""
        if self.length_fields != 1 or not self._last_length_field:
            return None
        match = _FINAL_CONTENT_LENGTH.fullmatch(self.headers[-1])
        if match is None:
            return None
        try:
            return int(match["length"])
        except ValueError:
            # An arbitrarily long decimal is not a usable framing declaration.
            return None

    def append_header(self, line: str) -> None:
        """Add one normalized logical line; the first line is the SIP start."""
        self.byte_length += len(line.encode("utf-8")) + (2 if self.headers else 4)
        self.headers.append(line)
        field = _FIELD_START.match(line)
        self._last_length_field = (
            field is not None and field["name"].lower() in ("content-length", "l")
        )
        if self._last_length_field:
            self.length_fields += 1

    def append_header_tail(self, line: str, *, limit: int | None = None) -> bool:
        """Join observed text without separators, atomically within a byte budget."""
        if not self.headers or self.in_body:
            return False
        size = len(line.encode("utf-8"))
        if limit is not None and self.byte_length + size > limit:
            return False
        self.headers[-1] += line
        self.byte_length += size
        return True

    def append_body_line(self, line: str) -> None:
        """Add one intact canonical body line, including its CRLF byte count."""
        self.in_body = True
        self.body.append(line)
        size = len(line.encode("utf-8")) + 2
        self.body_length += size
        self.byte_length += size

    def append(self, chunk: str) -> None:
        """Apply the import-compatible legacy content-only normalization rules."""
        for physical_line in chunk.splitlines() or [chunk]:
            line = physical_line.lstrip().rstrip("\r")
            if not line.strip():
                continue

            if self.in_body:
                self.append_body_line(line)
                continue

            if not self.headers:
                self.append_header(line)
            elif _HEADER_START.match(line):
                self.append_header(line)
            else:
                self.append_header_tail(line)

            if _CONTENT_LENGTH.fullmatch(self.headers[-1]):
                self.in_body = True

    def wire(self) -> str | None:
        if not self.headers:
            return None
        message = "\r\n".join(self.headers) + "\r\n\r\n"
        if self.body:
            message += "".join(line + "\r\n" for line in self.body)
        return message


def reconstruct_sip_wire(chunks: list[str]) -> str | None:
    """Return the existing canonical CRLF representation of accepted fragments."""
    builder = _SIPWireBuilder()
    for chunk in chunks:
        builder.append(chunk)
    return builder.wire()
