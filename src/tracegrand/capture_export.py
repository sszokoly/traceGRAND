"""Validated, atomic PCAP exports for dashboard-only capture downloads.

Blocking methods belong in a settled filesystem worker, never the input loop.
Only the prepared PCAP receives the POSIX public-read grant; POSIX raw input
stays private. Windows uses creation/inheritance defaults, without access-control
changes or readability/privacy guarantees.
Nothing here sends a device command or transforms direct ATA API downloads.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from itertools import chain
from io import BytesIO
import ntpath
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import struct
import tarfile
from tempfile import mkdtemp
from threading import Event
from typing import BinaryIO
from zipfile import BadZipFile, LargeZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo
import zlib


class ExportError(OSError):
    """A fixed, secret-safe export failure, with no untrusted exception text."""

    def __init__(self, stage: str, reason: str = "could not complete") -> None:
        self.stage = stage
        super().__init__(f"Capture export {stage} {reason}")


class ExportCancelled(ExportError):
    """A cooperative worker cancellation; not an incomplete final capture."""

    def __init__(self) -> None:
        super().__init__("cancelled")


@dataclass(frozen=True, slots=True)
class ExportLimits:
    """Dashboard limits, independent of raw API downloads.

    Defaults: 256 entries, 1 MiB of archive metadata, 512 MiB of actual
    expanded output (including discarded auxiliaries), and 64 KiB chunks.
    TGZ counts physical headers and the entire expanded TAR stream, with a
    separate 513 MiB compressed-input bound. Raw PCAP bounds copied bytes;
    ZIP retains its central-directory and expanded-member accounting.
    """

    entries: int = 256
    directory_bytes: int = 1024 * 1024
    output_bytes: int = 512 * 1024 * 1024
    chunk_bytes: int = 64 * 1024
    tgz_input_bytes: int = 513 * 1024 * 1024

    def __post_init__(self) -> None:
        if min(
            self.entries, self.directory_bytes, self.output_bytes,
            self.chunk_bytes, self.tgz_input_bytes,
        ) < 1:
            raise ValueError("Export limits must be positive")


_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_CAPTURE_MAGICS = {*_PCAP_MAGICS, b"\x0a\x0d\x0d\x0a"}


def _invalid() -> ExportError:
    return ExportError("validation", "rejected an invalid or unsupported payload")


class _Budget:
    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.used = 0

    def consume(self, size: int) -> None:
        self.used += size
        if self.used > self.maximum:
            raise ExportError("validation", "exceeded an export resource limit")


class _GzipReader:
    """One complete gzip member, with bounded reads/output and no owning close.

    Every emitted byte is charged here, including TAR framing and discarded
    contents. Callers must read to EOF: a plausible prefix is not validation.
    """

    def __init__(
        self, source: BinaryIO, limits: ExportLimits,
        check_cancelled: Callable[[], None],
    ) -> None:
        self.source = source
        self.limits = limits
        self.check_cancelled = check_cancelled
        self.input = _Budget(limits.tgz_input_bytes)
        self.output = _Budget(limits.output_bytes)
        self.decoder = zlib.decompressobj(31)
        self.pending = b""
        self.input_eof = False
        self.finished = False

    def _finish(self) -> None:
        self.check_cancelled()
        if self.decoder.unused_data:
            raise _invalid()
        if not self.input_eof:
            extra = self.source.read(1)
            self.input.consume(len(extra))
            if extra:
                raise _invalid()
            self.input_eof = True
        self.finished = True

    def read(self, size: int) -> bytes:
        """Return at most one chunk; never accept an unbounded read request."""
        if size < 0:
            raise ValueError("A bounded gzip read is required")
        if not size:
            return b""
        while not self.finished:
            self.check_cancelled()
            if not self.pending and not self.input_eof:
                size_in = min(self.limits.chunk_bytes, self.input.maximum - self.input.used + 1)
                self.pending = self.source.read(size_in)
                self.input.consume(len(self.pending))
                self.input_eof = not self.pending
            try:
                output = self.decoder.decompress(self.pending, min(size, self.limits.chunk_bytes))
            except zlib.error:
                raise _invalid() from None
            self.pending = self.decoder.unconsumed_tail
            self.output.consume(len(output))
            if self.decoder.eof:
                self._finish()
            elif not output and self.input_eof and not self.pending:
                raise _invalid()
            if output:
                return output
        return b""

    def exact(self, size: int) -> bytes:
        """Assemble a fixed header or already-budgeted extension, not a file."""
        output = bytearray()
        while len(output) < size:
            block = self.read(size - len(output))
            if not block:
                raise _invalid()
            output.extend(block)
        return bytes(output)


def _tar_path(name: str) -> str:
    """Validate portable raw/effective names; never use them as output paths."""
    name = name.replace("\\", "/")
    parts = name.rstrip("/").split("/")
    if (
        not name or "\0" in name or name.startswith("/")
        or PureWindowsPath(name).drive or ":" in name
        or any(part in ("", "..") for part in parts)
        or any(ntpath.isreserved(part) for part in parts if part != ".")
        or any(ord(character) < 32 or ord(character) == 127 for character in name)
    ):
        raise _invalid()
    return "/".join(part for part in parts if part != ".")


class _TarReader:
    """Walk bounded TAR framing, without library extraction or member caching."""

    def __init__(
        self, source: BinaryIO, limits: ExportLimits,
        check_cancelled: Callable[[], None],
    ) -> None:
        self.reader = _GzipReader(source, limits, check_cancelled)
        self.check_cancelled = check_cancelled
        self.entries = _Budget(limits.entries)
        self.metadata = _Budget(limits.directory_bytes)
        self.seen: set[str] = set()
        self.global_pax: dict[str, str] = {}
        self.local_pax: dict[str, str] = {}
        self.local_pending = False

    def _end(self) -> None:
        if self.local_pending:
            raise _invalid()
        if any(self.reader.exact(512)):
            raise _invalid()
        padding = 0
        while block := self.reader.read(self.reader.limits.chunk_bytes):
            self.check_cancelled()
            if any(block):
                raise _invalid()
            padding += len(block)
        if padding % 512:
            raise _invalid()

    def _pax(self, data: bytes) -> dict[str, str]:
        """Decode only already-budgeted records, with a narrow supported key set."""
        allowed = {
            "path", "size", "mtime", "atime", "ctime", "uid", "gid",
            "uname", "gname", "comment", "charset", "hdrcharset",
        }
        fields: dict[str, str] = {}
        position = 0
        while position < len(data):
            self.check_cancelled()
            separator = data.find(b" ", position)
            digits = data[position:separator]
            if separator < 0 or not digits.isdigit() or len(digits) > 10:
                raise _invalid()
            length = int(digits)
            end = position + length
            if length < 5 or end > len(data) or end <= separator + 2 or data[end - 1:end] != b"\n":
                raise _invalid()
            key, equals, value = data[separator + 1:end - 1].partition(b"=")
            if not key or not equals:
                raise _invalid()
            name, text = key.decode("utf-8"), value.decode("utf-8")
            if name not in allowed or "\0" in text:
                raise _invalid()
            if name == "path" and text:
                _tar_path(text)
            if name == "size" and text:
                if not re.fullmatch(r"[0-9]+", text):
                    raise _invalid()
                if len(text) > 20 or int(text) > self.reader.limits.output_bytes:
                    raise ExportError("validation", "exceeded an export resource limit")
            if name in ("charset", "hdrcharset") and text not in ("", "ISO-IR 10646 2000 UTF-8"):
                raise _invalid()
            fields[name] = text
            position = end
        return fields

    def _extension(self, info: tarfile.TarInfo) -> None:
        # Charge the advertised, padded body before any variable-sized read or
        # parser allocation. All physical headers were charged in next().
        self.metadata.consume(info.size + (-info.size % 512))
        data = self.reader.exact(info.size)
        self.reader.exact(-info.size % 512)
        if info.type == tarfile.GNUTYPE_LONGNAME:
            if not data.endswith(b"\0"):
                raise _invalid()
            name = data[:-1].decode("utf-8")
            _tar_path(name)
            self.local_pax.setdefault("path", name)
            self.local_pending = True
        else:
            fields = self._pax(data)
            if info.type == tarfile.XGLTYPE:
                for key, value in fields.items():
                    if value:
                        self.global_pax[key] = value
                    else:
                        self.global_pax.pop(key, None)
            else:
                # Like recursive stdlib processing, an outer (earlier) local
                # extension overrides a later one, and both override globals.
                for key, value in fields.items():
                    self.local_pax.setdefault(key, value)
                self.local_pending = True

    def next(self) -> tarfile.TarInfo | None:
        while True:
            self.check_cancelled()
            header = self.reader.exact(512)
            if not any(header):
                self._end()
                return None
            self.entries.consume(1)
            self.metadata.consume(512)
            if header[257:265] not in (bytes(8), b"ustar\x0000", b"ustar  \0"):
                raise _invalid()
            try:
                info = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            except tarfile.HeaderError:
                raise _invalid() from None
            _tar_path(info.name)
            if info.size < 0:
                raise _invalid()
            if info.type in (tarfile.GNUTYPE_LONGNAME, tarfile.XHDTYPE, tarfile.XGLTYPE):
                self._extension(info)
                continue
            if info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                raise _invalid()
            fields = self.global_pax.copy()
            for key, value in self.local_pax.items():
                if value:
                    fields[key] = value
                else:
                    fields.pop(key, None)
            info.name = fields.get("path", info.name)
            info.size = int(fields.get("size", str(info.size)))
            if info.size > self.reader.limits.output_bytes:
                raise ExportError("validation", "exceeded an export resource limit")
            name = _tar_path(info.name)
            if (
                (info.isdir() and info.size != 0)
                or (not info.isdir() and not name) or name in self.seen
            ):
                raise _invalid()
            self.seen.add(name)
            self.local_pax = {}
            self.local_pending = False
            return info

    def body(self, size: int) -> Iterator[bytes]:
        remaining = size
        while remaining:
            self.check_cancelled()
            block = self.reader.read(min(remaining, self.reader.limits.chunk_bytes))
            if not block:
                raise _invalid()
            remaining -= len(block)
            yield block
        # Member padding is framing, not capture or metadata contents.
        self.reader.exact(-size % 512)


@dataclass(frozen=True, slots=True)
class _ZipLayout:
    entries: int
    directory: int
    directory_bytes: int


def _zip_layout(source: BinaryIO, limits: ExportLimits) -> _ZipLayout:
    """Bound metadata before ZipFile allocates its central-directory objects."""
    size = source.seek(0, os.SEEK_END)
    length = min(size, 65535 + 22)
    source.seek(size - length)
    tail = source.read(length)
    position = tail.rfind(b"PK\x05\x06")
    while position >= 0:
        if position + 22 <= len(tail):
            fields = struct.unpack_from("<4s4H2IH", tail, position)
            if position + 22 + fields[-1] == len(tail):
                break
        position = tail.rfind(b"PK\x05\x06", 0, position)
    if position < 0:
        raise _invalid()
    _, disk, directory_disk, local_count, count, directory_size, directory, _ = fields
    end_record = size - length + position
    if (
        disk or directory_disk or local_count != count
        or count == 0xFFFF or directory_size == 0xFFFFFFFF or directory == 0xFFFFFFFF
        or directory + directory_size != end_record
    ):
        raise _invalid()
    if count > limits.entries or directory_size > limits.directory_bytes:
        raise ExportError("validation", "exceeded an export resource limit")
    if end_record >= 20:
        source.seek(end_record - 20)
        if source.read(4) == b"PK\x06\x07":
            raise _invalid()
    return _ZipLayout(count, directory, directory_size)


def _member_kind(info: ZipInfo, seen: set[str]) -> bool:
    """Inspect paths/types even for members that will never be extracted."""
    name = info.orig_filename.replace("\\", "/")
    parts = name.rstrip("/").split("/")
    mode = stat.S_IFMT(info.external_attr >> 16)
    directory = info.is_dir() or mode == stat.S_IFDIR
    if (
        not name or "\0" in info.orig_filename
        or name.startswith("/") or PureWindowsPath(name).drive or ":" in name
        or any(part in ("", "..") for part in parts)
        or any(ntpath.isreserved(part) for part in parts if part != ".")
        or any(ord(character) < 32 for character in name)
        or name in seen
        or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
        or info.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or info.flag_bits & (1 | 0x40 | 0x2000)
        or info.compress_type not in (ZIP_STORED, ZIP_DEFLATED)
        or info.extract_version > 20 or info.volume != 0
        or info.file_size < 0 or info.compress_size < 0
        or (directory and info.file_size != 0)
    ):
        raise _invalid()
    seen.add(name)
    return directory


def _member_span(source: BinaryIO, info: ZipInfo, layout: _ZipLayout) -> tuple[int, int]:
    """Cross-check local metadata and descriptors before reading member data."""
    if not 0 <= info.header_offset < layout.directory:
        raise _invalid()
    source.seek(info.header_offset)
    header = source.read(30)
    if len(header) != 30:
        raise _invalid()
    signature, version, flags, method, _, _, crc, compressed, size, name_size, extra_size = (
        struct.unpack("<4s5H3I2H", header)
    )
    if (
        signature != b"PK\x03\x04" or version > 20
        or flags != info.flag_bits or method != info.compress_type
        or compressed == 0xFFFFFFFF or size == 0xFFFFFFFF
    ):
        raise _invalid()
    name = source.read(name_size)
    extra = source.read(extra_size)
    if len(name) != name_size or len(extra) != extra_size:
        raise _invalid()
    if name.decode("utf-8" if flags & 0x800 else "cp437") != info.orig_filename:
        raise _invalid()
    offset = 0
    while offset < len(extra):
        if offset + 4 > len(extra):
            raise _invalid()
        kind, length = struct.unpack_from("<HH", extra, offset)
        offset += 4 + length
        if kind == 1 or offset > len(extra):
            raise _invalid()
    start = source.tell()
    end = start + info.compress_size
    if end > layout.directory:
        raise _invalid()
    expected = (info.CRC, info.compress_size, info.file_size)
    if flags & 8:
        if any(value not in (0, wanted) for value, wanted in zip((crc, compressed, size), expected)):
            raise _invalid()
        source.seek(end)
        descriptor = source.read(16)
        wanted = struct.pack("<3I", *expected)
        if descriptor[:4] == b"PK\x07\x08" and descriptor[4:16] == wanted:
            end += 16
        elif descriptor[:12] == wanted:
            # An unsigned descriptor's CRC can itself equal the optional
            # signature; compare complete fields rather than only four bytes.
            end += 12
        else:
            raise _invalid()
        if end > layout.directory:
            raise _invalid()
    elif (crc, compressed, size) != expected:
        raise _invalid()
    return start, end


def _member_chunks(
    source: BinaryIO, info: ZipInfo, start: int, chunk_size: int,
    check_cancelled: Callable[[], None],
) -> Iterator[bytes]:
    """Check complete stored/DEFLATE streams, sizes and CRCs with bounded output.

    A decompressor's EOF is required. Merely stopping at an advertised file size
    would accept under-declared streams whose CRC covers only their prefix.
    """
    source.seek(start)
    remaining, actual, crc = info.compress_size, 0, 0
    decoder = zlib.decompressobj(-15) if info.compress_type == ZIP_DEFLATED else None
    if decoder is None and info.compress_size != info.file_size:
        raise _invalid()

    def checked(data: bytes) -> bytes:
        nonlocal actual, crc
        actual += len(data)
        if actual > info.file_size:
            raise _invalid()
        crc = zlib.crc32(data, crc)
        return data

    while remaining:
        check_cancelled()
        block = source.read(min(remaining, chunk_size))
        if not block:
            raise _invalid()
        remaining -= len(block)
        if decoder is None:
            yield checked(block)
            continue
        while block:
            check_cancelled()
            output = decoder.decompress(block, chunk_size)
            block = decoder.unconsumed_tail
            if decoder.unused_data or (decoder.eof and (block or remaining)):
                raise _invalid()
            if output:
                yield checked(output)
    if decoder is not None:
        while not decoder.eof:
            check_cancelled()
            output = decoder.decompress(b"", chunk_size)
            if not output:
                raise _invalid()
            yield checked(output)
    if actual != info.file_size or crc != info.CRC:
        raise _invalid()


def _validate_pcap(
    source: BinaryIO, chunk_size: int, check_cancelled: Callable[[], None],
) -> None:
    """Validate global/record structure to EOF without decoding packet contents."""
    header = source.read(24)
    if len(header) != 24 or header[:4] not in _PCAP_MAGICS:
        raise _invalid()
    order, precision = _PCAP_MAGICS[header[:4]]
    major, minor, _, _, snaplen, _ = struct.unpack(order + "HHIIII", header[4:])
    if (major, minor) != (2, 4) or not snaplen:
        raise _invalid()
    while True:
        check_cancelled()
        record = source.read(16)
        if not record:
            return
        if len(record) != 16:
            raise _invalid()
        _, fraction, captured, original = struct.unpack(order + "IIII", record)
        if fraction >= precision or captured > snaplen or captured > original:
            raise _invalid()
        while captured:
            check_cancelled()
            block = source.read(min(chunk_size, captured))
            if not block:
                raise _invalid()
            captured -= len(block)


def _plain(path: Path, *, directory: bool = False) -> os.stat_result:
    """Reject observed links, reparse points and special files, without following."""
    status = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not expected(status.st_mode)
        or getattr(status, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise OSError("Unsafe capture path")
    return status


class FilePermissions:
    """Apply POSIX modes; leave Windows creation/inheritance defaults unchanged.

    No Windows access-control APIs or mode/attribute emulation are used.
    Path/type checks still apply; Windows readability and privacy are not
    guaranteed. The platform is injectable without changing host path handling.
    """

    def __init__(self, *, platform: str | None = None) -> None:
        self.posix = (os.name if platform is None else platform) == "posix"

    def private_directory(self, path: Path) -> None:
        """Make POSIX staging private; only check path type on Windows."""
        _plain(path, directory=True)
        if self.posix:
            path.chmod(0o700)
            if stat.S_IMODE(_plain(path, directory=True).st_mode) != 0o700:
                raise OSError("Private capture directory is unavailable")

    def verify_private(self, path: Path) -> None:
        """Verify POSIX privacy; Windows path checks do not establish privacy."""
        status = _plain(path, directory=path.is_dir())
        if self.posix and (status.st_mode & 0o077 or status.st_uid != os.geteuid()):
            raise OSError("Private capture access is unavailable")

    def add_read(self, path: Path) -> None:
        """Add POSIX read bits without execute/ownership/parent changes."""
        _plain(path)
        if not self.posix:
            return
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise OSError("Unsafe prepared capture")
            mode = stat.S_IMODE(before.st_mode) | 0o444
            os.fchmod(fd, mode)
            after = os.fstat(fd)
            if (
                stat.S_IMODE(after.st_mode) != mode
                or (before.st_uid, before.st_gid) != (after.st_uid, after.st_gid)
            ):
                raise OSError("Capture read access is unavailable")
        finally:
            os.close(fd)


def local_now() -> datetime:
    return datetime.now().astimezone()


def validate_serial(serial: str) -> None:
    if not isinstance(serial, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", serial) is None:
        raise ExportError("identity", "requires a safe device serial number")


def pcap_name(serial: str, moment: datetime) -> str:
    """Use the supplied computer-local export time, not UTC or device time."""
    validate_serial(serial)
    return f"{serial}_{moment.year:04d}{moment:%m%d@%H%M%S}.pcap"


class CaptureExport:
    """Own one operation's temporary files, with an explicit publication marker.

    No TemporaryDirectory destructor may erase retained failure evidence. Cleanup
    operates on this object's owned staging only, never a final destination.
    """

    def __init__(
        self,
        directory: Path,
        serial: str,
        *,
        clock: Callable[[], datetime] = local_now,
        limits: ExportLimits = ExportLimits(),
        permissions: FilePermissions | None = None,
    ) -> None:
        validate_serial(serial)
        self.directory = directory
        self.serial = serial
        self.clock = clock
        self.limits = limits
        self.permissions = permissions or FilePermissions()
        self.staging: Path | None = None
        self.path: Path | None = None
        self.prepared: Path | None = None
        self.published: Path | None = None
        self.destination: Path | None = None
        self.diagnostic: Path | None = None
        self.raw_complete = False
        self.validated = False
        self.permissioned = False
        self.cleanup_complete = False
        self.cleanup_failed = False
        self.retention_failed = False
        self.stage = "preparation"
        self.cancelled = Event()

    def cancel(self) -> None:
        self.cancelled.set()

    def check_cancelled(self) -> None:
        if self.cancelled.is_set():
            raise ExportCancelled()

    def prepare(self) -> None:
        self.check_cancelled()
        if self.staging is not None:
            raise ExportError("preparation", "was already started")
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            _plain(self.directory, directory=True)
            self.staging = Path(mkdtemp(prefix=".capture-", dir=self.directory))
            self.permissions.private_directory(self.staging)
            self.check_cancelled()
            self.path = self.staging / "download.bin"
            self.prepared = self.staging / "prepared.pcap"
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            self.permissions.verify_private(self.path)
        except OSError as error:
            if isinstance(error, ExportError):
                raise
            raise ExportError("preparation") from None

    def downloaded(self) -> None:
        if self.path is None:
            raise ExportError("transfer", "has no staging file")
        _plain(self.path)
        self.raw_complete = True

    def _copy(self, chunks: Iterator[bytes], budget: _Budget, *, capture: bool) -> None:
        if capture:
            assert self.prepared is not None
            fd = os.open(self.prepared, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                output = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
        else:
            output = None
        try:
            for chunk in chunks:
                self.check_cancelled()
                budget.consume(len(chunk))
                if output is not None:
                    output.write(chunk)
        finally:
            if output is not None:
                output.close()

    def _unwrap(self, source: BinaryIO, budget: _Budget) -> None:
        layout = _zip_layout(source, self.limits)
        source.seek(layout.directory)
        catalogue = source.read(layout.directory_bytes)
        if len(catalogue) != layout.directory_bytes:
            raise _invalid()
        # Parse only the bounded catalogue. A library must not independently
        # rediscover an unvalidated EOCD inside the original archive's comment.
        # Local-header offsets remain the original absolute offsets: the
        # synthetic catalogue starts at zero and needs no concatenation shift.
        footer = struct.pack(
            "<4s4H2IH", b"PK\x05\x06", 0, 0, layout.entries, layout.entries,
            layout.directory_bytes, 0, 0,
        )
        with ZipFile(BytesIO(catalogue + footer)) as archive:
            infos = archive.infolist()
            if len(infos) != layout.entries:
                raise _invalid()
            seen: set[str] = set()
            members = []
            declared = 0
            for info in infos:
                self.check_cancelled()
                directory = _member_kind(info, seen)
                declared += info.file_size
                if declared > self.limits.output_bytes:
                    raise ExportError("validation", "exceeded an export resource limit")
                start, end = _member_span(source, info, layout)
                members.append((info, directory, start, end))
            end = 0
            for info, _, _, member_end in sorted(members, key=lambda item: item[0].header_offset):
                if info.header_offset != end:
                    raise _invalid()
                end = member_end
            if end != layout.directory:
                raise _invalid()
            candidates = 0
            for info, directory, start, _ in members:
                chunks = _member_chunks(
                    source, info, start, self.limits.chunk_bytes, self.check_cancelled,
                )
                prefix = []
                prefix_size = 0
                while prefix_size < 4:
                    block = next(chunks, b"")
                    if not block:
                        break
                    prefix.append(block)
                    prefix_size += len(block)
                first = b"".join(prefix)
                capture = not directory and (
                    Path(info.filename).suffix.lower() in (".pcap", ".cap", ".pcapng")
                    or first[:4] in _CAPTURE_MAGICS
                )
                if capture:
                    candidates += 1
                    if candidates != 1:
                        raise _invalid()
                self._copy(chain((first,), chunks), budget, capture=capture)
            if candidates != 1:
                raise _invalid()

    def _unwrap_tgz(self, source: BinaryIO, budget: _Budget) -> None:
        archive = _TarReader(source, self.limits, self.check_cancelled)
        candidates = 0
        while (info := archive.next()) is not None:
            chunks = archive.body(info.size)
            prefix = []
            size = 0
            while size < 4:
                block = next(chunks, b"")
                if not block:
                    break
                prefix.append(block)
                size += len(block)
            first = b"".join(prefix)
            capture = not info.isdir() and (
                Path(info.name).suffix.lower() in (".pcap", ".cap", ".pcapng")
                or first[:4] in _CAPTURE_MAGICS
            )
            if capture:
                candidates += 1
                if candidates != 1:
                    raise _invalid()
            # This is a separate defensive member-copy bound. Whole-stream TAR
            # accounting (including framing) belongs only to the gzip reader.
            self._copy(chain((first,), chunks), budget, capture=capture)
        if candidates != 1:
            raise _invalid()

    def validate(self) -> None:
        """Write exactly one bounded, complete classic PCAP into owned staging."""
        self.check_cancelled()
        self.stage = "validation"
        if not self.raw_complete or self.path is None or self.prepared is None:
            raise ExportError("validation", "requires a complete download")
        try:
            assert self.staging is not None
            _plain(self.staging, directory=True)
            _plain(self.path)
            budget = _Budget(self.limits.output_bytes)
            with self.path.open("rb") as source:
                magic = source.read(4)
                source.seek(0)
                if magic in _PCAP_MAGICS:
                    chunks = iter(lambda: source.read(self.limits.chunk_bytes), b"")
                    self._copy(chunks, budget, capture=True)
                elif magic in (b"PK\x03\x04", b"PK\x05\x06"):
                    self._unwrap(source, budget)
                elif magic[:2] == b"\x1f\x8b":
                    self._unwrap_tgz(source, budget)
                else:
                    raise _invalid()
            with self.prepared.open("rb") as source:
                _validate_pcap(source, self.limits.chunk_bytes, self.check_cancelled)
            self.validated = True
        except (
            OSError, BadZipFile, LargeZipFile, ValueError, NotImplementedError,
            struct.error, zlib.error,
        ) as error:
            try:
                self.prepared.unlink(missing_ok=True)
            except OSError:
                self.cleanup_failed = True
            if isinstance(error, ExportError):
                raise
            if isinstance(error, OSError):
                raise ExportError("validation", "could not read or prepare local output") from None
            raise _invalid() from None

    def grant_read(self) -> None:
        """Apply the platform policy, not a Windows readability guarantee."""
        self.check_cancelled()
        self.stage = "permissions"
        if not self.validated or self.prepared is None:
            raise ExportError("permissions", "requires a validated capture")
        try:
            self.permissions.add_read(self.prepared)
        except OSError:
            raise ExportError("permissions") from None
        self.permissioned = True

    def publish(self) -> None:
        """The only local commit point: same-filesystem, exact-name replacement."""
        self.check_cancelled()
        self.stage = "publication"
        if (
            not self.validated or not self.permissioned or self.prepared is None
            or self.published is not None
        ):
            raise ExportError("publication", "requires an unpublished prepared capture")
        try:
            _plain(self.directory, directory=True)
            assert self.staging is not None
            _plain(self.staging, directory=True)
            _plain(self.prepared)
            fd = os.open(self.prepared, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            if self.destination is None:
                self.destination = self.directory / pcap_name(self.serial, self.clock())
            try:
                _plain(self.destination)
            except FileNotFoundError:
                pass
            self.check_cancelled()
            os.replace(self.prepared, self.destination)
            # Written in this worker, not by the awaiting coroutine. Cancellation
            # cannot make a committed file look like incomplete staging.
            self.published = self.destination
        except OSError as error:
            if isinstance(error, ExportError):
                raise
            raise ExportError("publication") from None

    def _discard_prepared(self) -> None:
        if self.prepared is not None:
            if self.staging is not None:
                try:
                    _plain(self.staging, directory=True)
                except FileNotFoundError:
                    return
            self.prepared.unlink(missing_ok=True)

    def _retain(self) -> None:
        """Move complete raw bytes without applying the POSIX public-read grant."""
        assert self.path is not None
        assert self.staging is not None
        _plain(self.staging, directory=True)
        self.permissions.verify_private(self.path)
        root = self.directory / ".failed-captures"
        created = False
        try:
            root.mkdir(mode=0o700 if self.permissions.posix else 0o777)
            created = True
        except FileExistsError:
            pass
        if created:
            self.permissions.private_directory(root)
        self.permissions.verify_private(root)
        diagnostic_dir = Path(mkdtemp(prefix="capture-", dir=root))
        try:
            self.permissions.private_directory(diagnostic_dir)
            destination = diagnostic_dir / "download.bin"
            os.replace(self.path, destination)
            self.diagnostic = destination
            self.permissions.verify_private(destination)
        finally:
            # Only an empty directory created by this operation is removable.
            if self.diagnostic is None:
                diagnostic_dir.rmdir()

    def finish(self) -> None:
        """Settle local outcome without touching the published or remote file.

        Complete pre-commit failures retain raw input under .failed-captures.
        If moving that evidence fails, its owned staging becomes its durable
        diagnostic location. POSIX storage is private; Windows keeps defaults.
        There is no destructor or retention purge.
        """
        if self.published is None and self.raw_complete and self.diagnostic is None:
            try:
                self._retain()
            except OSError:
                self.retention_failed = True
                if self.path is not None and self.path.exists():
                    self.diagnostic = self.path
        try:
            self._discard_prepared()
        except OSError:
            self.cleanup_failed = True
            raise ExportError("temporary cleanup") from None
        self.cleanup()

    def cleanup(self) -> None:
        """Idempotent owned-staging cleanup; failures permanently gate Delete."""
        if (
            self.diagnostic is not None and self.staging is not None
            and self.diagnostic.is_relative_to(self.staging)
        ):
            return
        try:
            if self.staging is not None:
                try:
                    _plain(self.staging, directory=True)
                except FileNotFoundError:
                    pass
                else:
                    shutil.rmtree(self.staging)
            self.cleanup_complete = True
        except OSError:
            self.cleanup_failed = True
            raise ExportError("temporary cleanup") from None
