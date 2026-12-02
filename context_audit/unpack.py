"""Write a source archive into one directory under explicit extraction rules."""

from __future__ import annotations

import contextlib
import os
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from context_audit.target import MARKETPLACE_MANIFESTS
from context_audit.tarstream import ArchiveError, Member, TarLimits, members

_CHUNK = 64 * 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class UnpackError(Exception):
    status: str

    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


@dataclass(frozen=True)
class Limits:
    tar: TarLimits = TarLimits()
    file_bytes: int = 1_000_000
    written: int = 100 * 1024 * 1024
    paths: int = 50_000


@dataclass(frozen=True)
class Unpacked:
    files: int
    skipped: dict[str, int]  # "link" | "special" | "too-large" -> count


@dataclass
class _Seen:
    raw: tuple[str, ...]
    is_dir: bool
    explicit: bool


def _fold(component: str) -> str:
    return unicodedata.normalize("NFC", component).casefold()


# A marketplace manifest that is not written, or whose directory is not, must not read
# as an absent one, in any spelling a case-insensitive or normalizing file system would
# serve as it: so every manifest path and each of its ancestors is listed.
_MANIFEST_PARTS = frozenset(
    folded[:n]
    for folded in (tuple(_fold(p) for p in m.parts) for m in MARKETPLACE_MANIFESTS)
    for n in range(1, len(folded) + 1)
)


class _Names:
    """Every path claimed so far, keyed by its folded components."""

    def __init__(self, paths: int) -> None:
        self.wrapper: str | None = None
        self._paths = paths
        self._seen: dict[tuple[str, ...], _Seen] = {}

    def _allow(self, new: int) -> None:
        # Implicit parents count too, so a deep name cannot multiply directories.
        if len(self._seen) + new > self._paths:
            raise UnpackError("too-large")

    def claim(self, member: Member) -> tuple[str, ...]:
        """Return the components below the wrapper, or raise before anything is written."""
        wrapper, *rest = member.name.split("/")
        if wrapper in ("", ".", ".."):
            raise UnpackError("archive-malformed")
        if self.wrapper is None:
            self.wrapper = wrapper
        elif wrapper != self.wrapper:
            raise UnpackError("archive-malformed")
        if not rest:
            if member.kind != "dir" or self._seen.get(()) is not None:
                raise UnpackError("archive-malformed")
            self._allow(1)
            self._seen[()] = _Seen((), True, True)
            return ()
        if any(part in ("", ".", "..") for part in rest):
            raise UnpackError("archive-malformed")

        parts = tuple(rest)
        folded = tuple(_fold(part) for part in parts)
        new: list[int] = []
        for depth in range(1, len(parts)):
            seen = self._seen.get(folded[:depth])
            if seen is None:
                new.append(depth)
            elif seen.raw != parts[:depth] or not seen.is_dir:
                raise UnpackError("archive-malformed")

        is_dir = member.kind == "dir"
        seen = self._seen.get(folded)
        if seen is not None:
            if seen.raw != parts or seen.explicit or not (seen.is_dir and is_dir):
                raise UnpackError("archive-malformed")
            seen.explicit = True
            # Parents of a known path are already known, so nothing new is claimed.
            return parts
        self._allow(len(new) + 1)
        for depth in new:
            self._seen[folded[:depth]] = _Seen(parts[:depth], True, False)
        self._seen[folded] = _Seen(parts, is_dir, True)
        return parts


def _next(entries: Iterator[tuple[Member, Callable[[int], bytes]]]):
    try:
        return next(entries, None)
    except ArchiveError as error:
        raise UnpackError(error.status) from None


def _read(read: Callable[[int], bytes], n: int) -> bytes:
    try:
        data = read(n)
    except ArchiveError as error:
        raise UnpackError(error.status) from None
    if len(data) != n:
        raise UnpackError("archive-malformed")
    return data


def _open_dirs(root: int, parts: tuple[str, ...]) -> int:
    """Create and open each directory in turn below `root`, never following a link."""
    fd = os.dup(root)
    try:
        for part in parts:
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, 0o700, dir_fd=fd)
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def unpack(stream: BinaryIO, dest: Path, limits: Limits = Limits()) -> Unpacked:
    """Extract regular files and directories from `stream` into the empty directory `dest`."""
    try:
        root = os.open(dest, _DIR_FLAGS)
    except OSError:
        raise UnpackError("staging-failed") from None
    try:
        return _unpack(stream, root, limits)
    finally:
        os.close(root)


def _unpack(stream: BinaryIO, root: int, limits: Limits) -> Unpacked:
    names = _Names(limits.paths)
    skipped: dict[str, int] = {}
    files = 0
    written = 0
    entries = members(stream, limits.tar)
    while (item := _next(entries)) is not None:
        member, read = item
        parts = names.claim(member)
        dropped = None
        if member.kind in ("link", "special"):
            dropped = member.kind
        elif member.kind == "file" and member.size > limits.file_bytes:
            dropped = "too-large"
        if dropped is not None:
            skipped[dropped] = skipped.get(dropped, 0) + 1
            if tuple(_fold(p) for p in parts) in _MANIFEST_PARTS:
                skipped["manifest-dropped"] = skipped.get("manifest-dropped", 0) + 1
            continue
        if member.kind == "dir":
            try:
                os.close(_open_dirs(root, parts))
            except OSError:
                raise UnpackError("staging-failed") from None
            continue

        if written + member.size > limits.written:
            raise UnpackError("too-large")
        try:
            parent = _open_dirs(root, parts[:-1])
            try:
                fd = os.open(parts[-1], _FILE_FLAGS, 0o600, dir_fd=parent)
            finally:
                os.close(parent)
        except OSError:
            raise UnpackError("staging-failed") from None
        try:
            remaining = member.size
            while remaining:
                data = _read(read, min(remaining, _CHUNK))
                remaining -= len(data)
                try:
                    _write_all(fd, data)
                except OSError:
                    raise UnpackError("staging-failed") from None
        finally:
            os.close(fd)
        written += member.size
        files += 1
    if names.wrapper is None:
        # A source archive always holds its wrapper directory.
        raise UnpackError("archive-malformed")
    return Unpacked(files, skipped)
