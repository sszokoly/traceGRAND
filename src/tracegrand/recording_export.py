"""Bounded, user-owned, no-clobber WAV exports for dashboard recording saves.

Blocking stages run in the device owner's settled filesystem worker. Only TGZ
framing is shared with capture export; audio has its own output permissions,
replacement, and temporary-input policy. No method here sends a device command.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
import ntpath
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
from tempfile import mkdtemp
from threading import Event
from typing import BinaryIO
import zlib

from .capture_export import (
    ExportLimits, FilePermissions, _plain, _tar_path, _TarReader, local_now,
)


class RecordingExportError(OSError):
    """Only fixed, secret-safe stage/reason text reaches presentation."""

    def __init__(self, stage: str, reason: str = "could not complete") -> None:
        self.stage = stage
        super().__init__(f"Recording export {stage} {reason}")


class RecordingExportCancelled(RecordingExportError):
    def __init__(self) -> None:
        super().__init__("cancelled")


def _invalid() -> RecordingExportError:
    return RecordingExportError("validation", "rejected an invalid or unsupported payload")


def _invoking_owner() -> tuple[int, int]:
    """Use the real POSIX identity, or sudo's original identity when elevated."""
    uid, gid = os.getuid(), os.getgid()
    if os.geteuid() == 0:
        sudo = os.getenv("SUDO_UID"), os.getenv("SUDO_GID")
        if sudo != (None, None):
            if not all(value is not None and value.isascii() and value.isdecimal() for value in sudo):
                raise OSError("Recording output owner is unavailable")
            try:
                uid, gid = (int(value) for value in sudo)
            except ValueError:
                raise OSError("Recording output owner is unavailable") from None
            if not (0 <= uid < 2 ** 32 - 1 and 0 <= gid < 2 ** 32 - 1):
                raise OSError("Recording output owner is unavailable")
    return uid, gid


def wav_name(basename: str, moment: datetime) -> str:
    """Append computer-local transfer completion time to the original WAV stem."""
    if (
        not basename or "/" in basename or "\\" in basename or ":" in basename
        or not all(character.isprintable() for character in basename)
        or ntpath.isreserved(basename) or Path(basename).suffix.lower() != ".wav"
    ):
        raise _invalid()
    stem = basename[:-4]
    if not stem or stem in (".", "..") or ntpath.isreserved(stem):
        raise _invalid()
    return f"{stem}_{moment.year:04d}{moment:%m%d@%H%M%S}.wav"


def _validate_wav(
    source: BinaryIO, chunk_size: int, check_cancelled: Callable[[], None],
) -> None:
    """Validate RIFF/chunk framing without decoding or rewriting audio."""
    size = source.seek(0, os.SEEK_END)
    source.seek(0)
    header = source.read(12)
    if (
        len(header) != 12 or header[:4] != b"RIFF" or header[8:] != b"WAVE"
        or struct.unpack_from("<I", header, 4)[0] != size - 8
    ):
        raise _invalid()
    remaining = size - 12
    fmt = None
    data_found = False
    while remaining:
        check_cancelled()
        if remaining < 8:
            raise _invalid()
        header = source.read(8)
        if len(header) != 8:
            raise _invalid()
        name, length = struct.unpack("<4sI", header)
        remaining -= 8
        padded = length + length % 2
        if padded > remaining:
            raise _invalid()
        consumed = 0
        if name == b"fmt ":
            if fmt is not None or length < 16:
                raise _invalid()
            fields = source.read(min(length, 40))
            if len(fields) != min(length, 40):
                raise _invalid()
            consumed = len(fields)
            codec, channels, rate, byte_rate, alignment, bits = struct.unpack_from("<HHIIHH", fields)
            if not all((codec, channels, rate, byte_rate, alignment)):
                raise _invalid()
            if length == 17 or (
                length >= 18 and struct.unpack_from("<H", fields, 16)[0] != length - 18
            ):
                raise _invalid()
            if codec == 0xFFFE and length < 40:
                raise _invalid()
            if codec in (1, 3) and (
                not bits or bits % 8 or alignment != channels * (bits // 8)
                or byte_rate != rate * alignment
                or (codec == 3 and bits not in (32, 64))
            ):
                raise _invalid()
            fmt = codec, alignment
        elif name == b"data":
            if fmt is None or data_found:
                raise _invalid()
            if fmt[0] in (1, 3) and length % fmt[1]:
                raise _invalid()
            data_found = True
        unread = padded - consumed
        while unread:
            check_cancelled()
            block = source.read(min(unread, chunk_size))
            if not block:
                raise _invalid()
            unread -= len(block)
        remaining -= padded
    if fmt is None or not data_found:
        raise _invalid()


class RecordingExport:
    """Own one save attempt, including its publication commit marker."""

    def __init__(
        self,
        directory: Path,
        *,
        clock: Callable[[], datetime] = local_now,
        limits: ExportLimits = ExportLimits(),
        permissions: FilePermissions | None = None,
    ) -> None:
        self.directory = directory
        self.clock = clock
        self.limits = limits
        self.permissions = permissions or FilePermissions()
        self.staging: Path | None = None
        self.path: Path | None = None
        self.prepared: Path | None = None
        self.destination: Path | None = None
        self.published: Path | None = None
        self.basename: str | None = None
        self.moment: datetime | None = None
        self.raw_complete = False
        self.validated = False
        self.cleanup_complete = False
        self.cleanup_failed = False
        self.stage = "preparation"
        self.cancelled = Event()
        self._output_owner: tuple[int, int] | None = None

    def cancel(self) -> None:
        self.cancelled.set()

    def check_cancelled(self) -> None:
        if self.cancelled.is_set():
            raise RecordingExportCancelled()

    def _private_file(self, fd: int) -> None:
        if self.permissions.posix:
            os.fchmod(fd, 0o600)
            status = os.fstat(fd)
            if (
                not stat.S_ISREG(status.st_mode) or stat.S_IMODE(status.st_mode) != 0o600
                or status.st_uid != os.geteuid()
            ):
                raise OSError("Private recording file is unavailable")

    def _output_access(self, fd: int, mode: int, *, directory: bool = False) -> None:
        """Set exact output metadata on an owned descriptor, never its pathname."""
        if not self.permissions.posix:
            return
        if self._output_owner is None:
            raise OSError("Recording output owner is unavailable")
        before = os.fstat(fd)
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        if not expected(before.st_mode) or before.st_uid not in (
            os.geteuid(), self._output_owner[0],
        ):
            raise OSError("Recording output is not owned by this user")
        if (before.st_uid, before.st_gid) != self._output_owner:
            os.fchown(fd, *self._output_owner)
        os.fchmod(fd, mode)
        after = os.fstat(fd)
        if (
            not expected(after.st_mode) or stat.S_IMODE(after.st_mode) != mode
            or (after.st_uid, after.st_gid) != self._output_owner
        ):
            raise OSError("Recording output access is unavailable")

    def prepare(self) -> None:
        self.check_cancelled()
        if self.staging is not None:
            raise RecordingExportError("preparation", "was already started")
        try:
            if self.permissions.posix:
                self._output_owner = _invoking_owner()
            self.directory.mkdir(mode=0o755, parents=True, exist_ok=True)
            _plain(self.directory, directory=True)
            if self.permissions.posix:
                fd = os.open(
                    self.directory,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                )
                try:
                    self._output_access(fd, 0o755, directory=True)
                finally:
                    os.close(fd)
            self.staging = Path(mkdtemp(prefix=".recording-", dir=self.directory))
            self.permissions.private_directory(self.staging)
            self.path = self.staging / "download.tgz"
            self.prepared = self.staging / "prepared.wav"
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                self._private_file(fd)
            finally:
                os.close(fd)
            self.permissions.verify_private(self.path)
            self.check_cancelled()
        except RecordingExportError:
            raise
        except OSError:
            raise RecordingExportError("preparation") from None

    def downloaded(self) -> None:
        if self.path is None:
            raise RecordingExportError("transfer", "has no staging file")
        try:
            _plain(self.path)
        except OSError:
            raise RecordingExportError("transfer") from None
        if self.moment is None:
            self.moment = self.clock()
        self.raw_complete = True

    def validate(self) -> None:
        self.stage = "validation"
        self.check_cancelled()
        if not self.raw_complete or self.path is None or self.prepared is None:
            raise RecordingExportError("validation", "requires a complete download")
        try:
            assert self.staging is not None
            _plain(self.staging, directory=True)
            _plain(self.path)
            candidates = 0
            with self.path.open("rb") as source:
                archive = _TarReader(source, self.limits, self.check_cancelled)
                while (info := archive.next()) is not None:
                    parts = PurePosixPath(_tar_path(info.name)).parts
                    selected = (
                        info.isreg() and len(parts) >= 3 and parts[:2] == ("ram", "record")
                        and PurePosixPath(parts[-1]).suffix.lower() == ".wav"
                    )
                    if selected:
                        candidates += 1
                        if candidates != 1:
                            raise _invalid()
                        assert self.moment is not None
                        wav_name(parts[-1], self.moment)
                        self.basename = parts[-1]
                        fd = os.open(self.prepared, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        try:
                            self._private_file(fd)
                            with os.fdopen(fd, "wb", closefd=False) as output:
                                for block in archive.body(info.size):
                                    self.check_cancelled()
                                    output.write(block)
                        finally:
                            os.close(fd)
                    else:
                        for _ in archive.body(info.size):
                            self.check_cancelled()
            if candidates != 1:
                raise _invalid()
            with self.prepared.open("rb") as source:
                _validate_wav(source, self.limits.chunk_bytes, self.check_cancelled)
            self.validated = True
        except RecordingExportError:
            raise
        except (OSError, ValueError, struct.error, zlib.error):
            # Includes fixed capture-reader errors, never their capture wording,
            # exception payloads, archive contents, or arbitrary filesystem text.
            raise _invalid() from None

    def publish(self) -> None:
        self.stage = "publication"
        self.check_cancelled()
        if (
            not self.validated or self.prepared is None or self.basename is None
            or self.moment is None or self.published is not None
        ):
            raise RecordingExportError("publication", "requires an unpublished validated WAV")
        try:
            _plain(self.directory, directory=True)
            assert self.staging is not None
            _plain(self.staging, directory=True)
            _plain(self.prepared)
            self.permissions.verify_private(self.prepared)
            fd = os.open(self.prepared, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                if self.permissions.posix:
                    before = os.fstat(fd)
                    if (
                        not stat.S_ISREG(before.st_mode)
                        or stat.S_IMODE(before.st_mode) != 0o600
                        or before.st_uid != os.geteuid()
                    ):
                        raise OSError("Private recording access changed")
                    self._output_access(fd, 0o644)
                os.fsync(fd)
            finally:
                os.close(fd)
            self.destination = self.directory / wav_name(self.basename, self.moment)
            self.check_cancelled()
            os.link(self.prepared, self.destination, follow_symlinks=False)
            # Commit recorded in this worker, even if the caller is cancelled
            # before it can receive this method's result.
            self.published = self.destination
        except OSError:
            raise RecordingExportError("publication") from None

    def finish(self) -> None:
        """Clean owned staging only; never retain a failed TGZ or unlink final WAV."""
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
            raise RecordingExportError("temporary cleanup") from None
