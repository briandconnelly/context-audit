"""Read a single gzip member and parse a bounded ustar stream."""

from __future__ import annotations

import re
import unicodedata
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from decimal import Decimal
from typing import BinaryIO

_CHUNK = 64 * 1024
_BLOCK = 512
_ZERO_BLOCK = bytes(_BLOCK)
_KINDS = {
    b"0": "file",
    b"\0": "file",
    b"7": "file",
    b"5": "dir",
    b"1": "link",
    b"2": "link",
    b"3": "special",
    b"4": "special",
    b"6": "special",
}
_GLOBAL_KEYS = {b"comment", b"mtime"}
_LOCAL_KEYS = {
    b"path",
    b"size",
    b"linkpath",
    b"mtime",
    b"atime",
    b"ctime",
    b"uid",
    b"gid",
    b"uname",
    b"gname",
}


class ArchiveError(Exception):
    status: str

    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


@dataclass(frozen=True)
class TarLimits:
    decompressed: int = 200 * 1024 * 1024
    members: int = 20_000
    path_bytes: int = 1024
    depth: int = 32
    extension_bytes: int = 8192


@dataclass(frozen=True)
class Member:
    name: str  # Effective name after pax overrides.
    kind: str  # "file" | "dir" | "link" | "special"
    size: int  # Zero for non-files.


class Gunzip:
    """Bounded reader of exactly one gzip member."""

    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self._stream = stream
        self._decoder = zlib.decompressobj(wbits=31)
        self._remaining = limit

    def read(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("negative read size")
        if self._remaining < 0:
            raise ArchiveError("too-large")

        data = bytearray()
        while len(data) < n and not self._decoder.eof:
            chunk = self._decoder.unconsumed_tail or self._stream.read(_CHUNK)
            # Allow one byte beyond the budget to distinguish excess output from EOF.
            maximum = min(n - len(data), self._remaining + 1, _CHUNK)
            try:
                output = self._decoder.decompress(chunk, maximum)
            except zlib.error:
                raise ArchiveError("archive-malformed") from None
            if not chunk and not output and not self._decoder.eof:
                raise ArchiveError("archive-malformed")
            self._remaining -= len(output)
            if self._remaining < 0:
                raise ArchiveError("too-large")
            data.extend(output)
        return bytes(data)

    def finish(self) -> None:
        # Reading past the last byte also checks a trailer split across source reads.
        if self.read(1) or self._decoder.unused_data or self._stream.read(1):
            raise ArchiveError("archive-malformed")


def _read_exact(reader: Gunzip, size: int) -> bytes:
    data = reader.read(size)
    if len(data) != size:
        raise ArchiveError("archive-malformed")
    return data


class _Payload:
    def __init__(self, reader: Gunzip, size: int) -> None:
        self._reader = reader
        self._remaining = size

    def read(self, n: int) -> bytes:
        data = _read_exact(self._reader, min(n, self._remaining))
        self._remaining -= len(data)
        return data

    def skip(self, trailing: int) -> None:
        remaining = self._remaining + trailing
        while remaining:
            size = min(remaining, _CHUNK)
            _read_exact(self._reader, size)
            remaining -= size
        self._remaining = 0


def _octal(field: bytes) -> int:
    digits = field.lstrip(b" ").rstrip(b"\0 ")
    if not re.fullmatch(rb"[0-7]+", digits):
        raise ArchiveError("archive-malformed")
    return int(digits, 8)


def _pax_fields(data: bytes, allowed: set[bytes]) -> dict[bytes, bytes]:
    fields: dict[bytes, bytes] = {}
    offset = 0
    while offset < len(data):
        space = data.find(b" ", offset)
        if space == -1:
            raise ArchiveError("archive-malformed")
        digits = data[offset:space].lstrip(b"0")
        if not digits.isdigit() or len(digits) > len(str(len(data) - offset)):
            raise ArchiveError("archive-malformed")
        end = offset + int(digits)
        if not space + 1 < end <= len(data) or data[end - 1] != ord("\n"):
            raise ArchiveError("archive-malformed")

        key, separator, value = data[space + 1 : end - 1].partition(b"=")
        if not separator or key not in allowed or (key == b"size" and not value.isdigit()):
            raise ArchiveError("archive-malformed")
        fields[key] = value
        offset = end
    return fields


def _member_name(raw: bytes, kind: str, limits: TarLimits) -> str:
    if len(raw) > limits.path_bytes:
        raise ArchiveError("archive-malformed")
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ArchiveError("archive-malformed") from None
    if kind == "dir":
        name = name.removesuffix("/")
    if (name and name.count("/") + 1 > limits.depth) or "\\" in name:
        raise ArchiveError("archive-malformed")
    if any(unicodedata.category(char) == "Cc" for char in name):
        raise ArchiveError("archive-malformed")
    return name


def members(
    stream: BinaryIO, limits: TarLimits = TarLimits()
) -> Iterator[tuple[Member, Callable[[int], bytes]]]:
    """Yield each member and a reader scoped to its file payload."""
    reader = Gunzip(stream, limits.decompressed)
    local: dict[bytes, bytes] = {}
    pending_local = False
    count = 0
    while (block := _read_exact(reader, _BLOCK)) != _ZERO_BLOCK:
        checksum = sum(block[:148]) + 8 * ord(" ") + sum(block[156:])
        if block[257:263] != b"ustar\0" or _octal(block[148:156]) != checksum:
            raise ArchiveError("archive-malformed")
        size = _octal(block[124:136])
        flag = block[156:157]
        if flag in (b"x", b"g"):
            if size > limits.extension_bytes:
                raise ArchiveError("archive-malformed")
            data = _read_exact(reader, size)
            if flag == b"x":
                local.update(_pax_fields(data, _LOCAL_KEYS))
                pending_local = True
            else:
                _pax_fields(data, _GLOBAL_KEYS)
            _read_exact(reader, -size % _BLOCK)
            continue

        kind = _KINDS.get(flag)
        if kind is None:
            raise ArchiveError("archive-malformed")
        count += 1
        if count > limits.members:
            raise ArchiveError("too-large")

        raw_name = block[:100].partition(b"\0")[0]
        prefix = block[345:500].partition(b"\0")[0]
        if prefix:
            raw_name = prefix + b"/" + raw_name
        name = _member_name(local.get(b"path", raw_name), kind, limits)
        if b"size" in local:
            # Decimal avoids Python's string-to-int digit ceiling for valid pax sizes.
            size = int(Decimal(local[b"size"].decode("ascii")))
        local.clear()
        pending_local = False

        file_size = size if kind == "file" else 0
        payload = _Payload(reader, file_size)
        yield Member(name, kind, file_size), payload.read
        # Non-file entries expose no payload. Skip their declared bytes as well as padding.
        payload.skip(size - file_size + (-size % _BLOCK))

    if _read_exact(reader, _BLOCK) != _ZERO_BLOCK:
        raise ArchiveError("archive-malformed")
    while data := reader.read(_CHUNK):
        if data.strip(b"\0"):
            raise ArchiveError("archive-malformed")
    reader.finish()
    if pending_local:
        raise ArchiveError("archive-malformed")
