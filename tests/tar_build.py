"""Build small archives, including headers an ordinary writer would refuse."""

from __future__ import annotations

import gzip
import io
import tarfile
from collections.abc import Iterable


def header(
    name: bytes | str,
    size: int | bytes = 0,
    typeflag: bytes = b"0",
    prefix: bytes = b"",
    **fields: bytes,
) -> bytes:
    """Write a ustar header with optional raw field overrides and a valid checksum."""
    name = name.encode("utf-8") if isinstance(name, str) else name
    size = f"{size:011o}\0".encode("ascii") if isinstance(size, int) else size
    values = (
        (name, 100),
        (fields.pop("mode", b"0000644\0"), 8),
        (fields.pop("uid", b"0000000\0"), 8),
        (fields.pop("gid", b"0000000\0"), 8),
        (size, 12),
        (fields.pop("mtime", b"00000000000\0"), 12),
        (b" " * 8, 8),
        (typeflag, 1),
        (fields.pop("linkname", b""), 100),
        (fields.pop("magic", b"ustar\0"), 6),
        (fields.pop("version", b"00"), 2),
        (fields.pop("uname", b""), 32),
        (fields.pop("gname", b""), 32),
        (fields.pop("devmajor", b""), 8),
        (fields.pop("devminor", b""), 8),
        (prefix, 155),
        (b"", 12),
    )
    checksum = fields.pop("checksum", None)
    assert not fields and all(len(value) <= width for value, width in values)
    block = b"".join(value.ljust(width, b"\0") for value, width in values)
    checksum = f"{sum(block):06o}\0 ".encode("ascii") if checksum is None else checksum
    assert len(checksum) <= 8
    return block[:148] + checksum.ljust(8, b"\0") + block[156:]


def tar_bytes(blocks: Iterable[bytes]) -> bytes:
    return b"".join(blocks) + b"\0" * 1024


def github_archive(files: dict[str, bytes], wrapper: str = "o-r-0123abc") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": "0" * 40}
    ) as archive:
        root = tarfile.TarInfo(wrapper)
        root.type = tarfile.DIRTYPE
        archive.addfile(root)
        for path, body in files.items():
            member = tarfile.TarInfo(f"{wrapper}/{path}")
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))
    return buffer.getvalue()


def padded(data: bytes) -> bytes:
    """Pad a payload to the next 512-byte block."""
    return data + b"\0" * (-len(data) % 512)


def entry(name: bytes | str, body: bytes = b"", typeflag: bytes = b"0", **fields: bytes) -> bytes:
    """Write a header and its padded payload."""
    return header(name, len(body), typeflag, **fields) + padded(body)


def extension(typeflag: bytes, *records: tuple[bytes, bytes]) -> bytes:
    """Write a pax extension record (`x` or `g`) holding the given key-value pairs."""
    data = b""
    for key, value in records:
        line = b" " + key + b"=" + value + b"\n"
        size = len(line) + 1
        while len(line) + len(str(size)) != size:
            size = len(line) + len(str(size))
        data += str(size).encode("ascii") + line
    return header(b"pax", len(data), typeflag) + padded(data)


def gzip_tar(*blocks: bytes) -> bytes:
    """Gzip a tar of the given blocks, with its terminator."""
    return gzip.compress(tar_bytes(blocks))
