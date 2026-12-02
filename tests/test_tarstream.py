"""Strict gzip and tar framing, bounded before extraction."""

from __future__ import annotations

import gzip
import io
import os
import shutil
import subprocess
import tarfile
import zlib
from dataclasses import replace
from pathlib import Path

import pytest

from context_audit.tarstream import ArchiveError, Gunzip, Member, TarLimits, members
from tests.tar_build import github_archive, header, tar_bytes

_ZERO = b"\0" * 512
_LIMITS = TarLimits()


def _payload(data: bytes) -> bytes:
    return data + b"\0" * (-len(data) % 512)


def _pax_payload(key: bytes, value: bytes) -> bytes:
    line = b" " + key + b"=" + value + b"\n"
    size = len(line) + 1
    while len(line) + len(str(size)) != size:
        size = len(line) + len(str(size))
    return str(size).encode("ascii") + line


def _extension(typeflag: bytes, *fields: tuple[bytes, bytes]) -> bytes:
    data = b"".join(_pax_payload(key, value) for key, value in fields)
    return header(b"pax", len(data), typeflag) + _payload(data)


def _archive(*blocks: bytes) -> io.BytesIO:
    return io.BytesIO(gzip.compress(tar_bytes(blocks)))


def _collect(stream: io.BytesIO) -> list[tuple[Member, bytes]]:
    return [(member, read(member.size + 1)) for member, read in members(stream)]


def _fails(stream: io.BytesIO, status: str = "archive-malformed", limits: TarLimits = _LIMITS):
    with pytest.raises(ArchiveError) as error:
        list(members(stream, limits))
    assert error.value.status == status


def test_plain_archive_members_and_payloads():
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        root = tarfile.TarInfo("root")
        root.type = tarfile.DIRTYPE
        archive.addfile(root)
        regular = tarfile.TarInfo("root/regular")
        regular.size = 4
        archive.addfile(regular, io.BytesIO(b"body"))
    stream.seek(0)
    assert _collect(stream) == [
        (Member("root", "dir", 0), b""),
        (Member("root/regular", "file", 4), b"body"),
    ]

    kinds = [(b"\0", "file"), (b"7", "file"), (b"1", "link"), (b"2", "link")]
    kinds += [(flag, "special") for flag in (b"3", b"4", b"6")]
    stream = _archive(*(header(b"entry", typeflag=flag) for flag, _ in kinds))
    assert _collect(stream) == [(Member("entry", kind, 0), b"") for _, kind in kinds]


def test_git_style_global_pax_comment_is_accepted():
    assert _collect(io.BytesIO(github_archive({"SKILL.md": b"skill"}, "root"))) == [
        (Member("root", "dir", 0), b""),
        (Member("root/SKILL.md", "file", 5), b"skill"),
    ]


@pytest.mark.parametrize("key", [b"path", b"size", b"other"])
def test_global_pax_with_other_key_is_malformed(key):
    _fails(_archive(_extension(b"g", (key, b"x")), header(b"member")))


def test_pax_path_and_size_override_apply_to_next_member_only():
    local = _extension(b"x", (b"path", b"root/../over=ride"), (b"size", b"3"), (b"uid", b"1"))
    stream = _archive(local, header(b"original", 600), _payload(b"one"), header(b"next"))
    assert _collect(stream) == [
        (Member("root/../over=ride", "file", 3), b"one"),
        (Member("next", "file", 0), b""),
    ]


@pytest.mark.parametrize("fields", [(), ((b"path", b"unused"),)], ids=["empty", "path"])
def test_local_pax_without_a_member_is_malformed(fields):
    _fails(_archive(header(b"first"), _extension(b"x", *fields)))


@pytest.mark.parametrize(
    "record",
    [
        b"13 unknown=x\n",
        b"21 GNU.sparse.name=x\n",
        b"7 path=x\n",
        b"11 path=x\n",
        b"11 size=-1\n",
    ],
    ids=["unknown", "sparse", "length-too-short", "length-too-long", "nondecimal-size"],
)
def test_pax_unknown_key_and_gnu_sparse_key_are_malformed(record):
    _fails(_archive(header(b"pax", len(record), b"x"), _payload(record), header(b"member")))


def test_global_pax_mtime_is_accepted_and_ignored():
    global_pax = _extension(b"g", (b"comment", b"commit"), (b"mtime", b"9000000000.125"))
    assert _collect(_archive(global_pax, header(b"next"))) == [(Member("next", "file", 0), b"")]


@pytest.mark.parametrize("flag", [b"L", b"K"])
def test_gnu_longname_and_longlink_are_malformed(flag):
    _fails(_archive(header(b"gnu", 2, flag), _payload(b"x\0"), header(b"member")))


@pytest.mark.skipif(shutil.which("git") is None, reason="git is unavailable")
def test_real_git_archive_is_accepted(tmp_path: Path):
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Archive Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Archive Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        # A raw timestamp beyond the ustar mtime field forces a global pax mtime.
        "GIT_AUTHOR_DATE": "@9000000000 +0000",
        "GIT_COMMITTER_DATE": "@9000000000 +0000",
    }

    def git(*args: str) -> bytes:
        result = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", *args],
            cwd=tmp_path,
            env=env,
            check=False,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        return result.stdout

    git("init", "--quiet", "--template=")
    prefix_path = f"{'a' * 80}/{'b' * 80}.md"
    pax_path = f"{'c' * 140}/{'d' * 140}.md"
    for path in (prefix_path, pax_path):
        destination = tmp_path / path
        destination.parent.mkdir()
        destination.write_bytes(b"body")
    (tmp_path / "link").symlink_to(pax_path)
    git("add", ".")
    git("commit", "--quiet", "-m", "Archive fixture")

    raw = git("archive", "--format=tar.gz", "--prefix=root/", "HEAD")
    reader = Gunzip(io.BytesIO(raw), TarLimits().decompressed)
    assert reader.read(512)[156:157] == b"g"
    assert b" mtime=" in reader.read(512)
    entries = {member.name: (member.kind, body) for member, body in _collect(io.BytesIO(raw))}
    assert entries["root"] == ("dir", b"")
    assert entries["root/link"] == ("link", b"")
    assert entries[f"root/{prefix_path}"] == ("file", b"body")
    assert entries[f"root/{pax_path}"] == ("file", b"body")


def test_field_padding_and_unterminated_name_fields():
    name = b"n" * 100
    prefix = b"p" * 155
    first = header(name, b"   000001 \0 ", prefix=prefix)
    second = header(b"short\0ignored", b"000000000000", prefix=b"pre\0ignored")
    assert _collect(_archive(first, _payload(b"x"), second)) == [
        (Member((prefix + b"/" + name).decode(), "file", 1), b"x"),
        (Member("pre/short", "file", 0), b""),
    ]
    _fails(_archive(header(b"without-magic", magic=b"")))


def test_stream_exception_propagates_unchanged():
    error = OSError("stream read failed")

    class BrokenStream(io.BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            raise error

    with pytest.raises(OSError) as exc:
        list(members(BrokenStream()))
    assert exc.value is error


@pytest.mark.parametrize("flag", [b"x", b"g"])
def test_extension_record_over_limit_is_malformed_before_reading_it(flag):
    class OnlyHeader(io.BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            data = super().read(size)
            assert data, "parser tried to read the oversized extension payload"
            return data

    block = header(b"pax", 17, flag)
    compressor = zlib.compressobj(wbits=31)
    stream = OnlyHeader(compressor.compress(block) + compressor.flush(zlib.Z_SYNC_FLUSH))
    _fails(stream, limits=replace(TarLimits(), extension_bytes=16))


def test_prefix_field_joins_name():
    stream = _archive(header(b"dir/", typeflag=b"5", prefix=b"root"), header(b""))
    assert _collect(stream) == [
        (Member("root/dir", "dir", 0), b""),
        (Member("", "file", 0), b""),
    ]


def test_gnu_sparse_typeflag_is_malformed():
    _fails(_archive(header(b"sparse", typeflag=b"S")))


def test_unknown_typeflag_is_malformed():
    _fails(_archive(header(b"unknown", typeflag=b"Z")))


def test_bad_checksum_in_a_later_header_is_malformed():
    good = header(b"first")
    bad = bytearray(header(b"second"))
    bad[0] = ord("x")
    _fails(_archive(good, bytes(bad)))


@pytest.mark.parametrize("tail", [b"", _ZERO, b"incomplete header"])
def test_missing_terminator_is_malformed(tail):
    _fails(io.BytesIO(gzip.compress(header(b"member") + tail)))


def test_single_zero_block_then_data_is_malformed():
    _fails(_archive(header(b"first"), _ZERO, header(b"second")))


def test_nonzero_bytes_after_terminator_are_malformed():
    _fails(io.BytesIO(gzip.compress(tar_bytes([header(b"member")]) + b"\0x")))


def test_zero_padding_after_terminator_is_accepted():
    stream = io.BytesIO(gzip.compress(tar_bytes([header(b"member")]) + b"\0" * 513))
    assert _collect(stream) == [(Member("member", "file", 0), b"")]


@pytest.mark.parametrize("size", [b"\x80" + b"\0" * 11, b"-0000000001\0", b"00000000800\0"])
def test_base256_and_non_octal_size_are_malformed(size):
    _fails(_archive(header(b"member", size)))


@pytest.mark.parametrize("suffix", [b"one", b"one!", b"one!\0"])
def test_payload_cut_short_is_malformed(suffix):
    # The first case is missing file bytes; the others are missing block padding.
    _fails(io.BytesIO(gzip.compress(header(b"member", 4) + suffix)))


def test_unread_payload_is_skipped():
    stream = _archive(
        header(b"unread", 3),
        _payload(b"one"),
        header(b"partial", 3),
        _payload(b"two"),
        header(b"last", 5),
        _payload(b"three"),
    )
    iterator = members(stream)
    first, read_first = next(iterator)
    assert first == Member("unread", "file", 3)
    second, read_second = next(iterator)
    assert second == Member("partial", "file", 3)
    assert read_second(1) == b"t"
    third, read_third = next(iterator)
    assert third == Member("last", "file", 5)
    assert read_first(8) == read_second(8) == b""
    assert read_third(8) == b"three"
    assert read_third(1) == b""
    assert list(iterator) == []


@pytest.mark.parametrize(
    ("name", "limits"),
    [
        (b"root/\x1f", TarLimits()),
        (b"root/\x00tail", TarLimits()),
        (b"root/\xc2\x85", TarLimits()),
        (b"root/\\child", TarLimits()),
        (b"root/\xff", TarLimits()),
        ("root/é".encode(), replace(TarLimits(), path_bytes=6)),
        (b"root/child/file", replace(TarLimits(), depth=2)),
    ],
    ids=["control", "nul", "c1-control", "backslash", "utf8", "bytes", "depth"],
)
def test_name_rules(name, limits):
    _fails(_archive(_extension(b"x", (b"path", name)), header(b"member")), limits=limits)


def test_member_cap():
    first = header(b"first")
    global_pax = _extension(b"g", (b"comment", b"commit"))
    limits = replace(TarLimits(), members=1)
    assert len(list(members(_archive(global_pax, first), limits))) == 1
    _fails(_archive(global_pax, first, header(b"second")), "too-large", limits)


@pytest.mark.parametrize("limit", [511, 512, 1023, 2047, 2048])
def test_decompressed_cap_counts_headers_and_padding(limit):
    tar = tar_bytes([header(b"file", 1), _payload(b"x")]) + b"\0"
    assert len(tar) == 2049
    compressed = gzip.compress(tar)
    limits = replace(TarLimits(), decompressed=limit)
    _fails(io.BytesIO(compressed), "too-large", limits)
    assert len(list(members(io.BytesIO(compressed), replace(limits, decompressed=2049)))) == 1


@pytest.mark.parametrize("suffix", [b"", b"\0trailing", gzip.compress(b"second")])
def test_gunzip_truncated_trailing_and_second_member_fail(suffix):
    compressed = gzip.compress(b"body")
    data = compressed + suffix if suffix else compressed[:-1]
    stream = Gunzip(io.BytesIO(data), 100)
    assert stream.read(4) == b"body"
    with pytest.raises(ArchiveError) as error:
        stream.finish()
    assert error.value.status == "archive-malformed"


def test_gunzip_output_per_call_is_bounded(monkeypatch):
    original = zlib.decompressobj
    calls = []

    class Meter:
        def __init__(self, *args, **kwargs):
            self.decoder = original(*args, **kwargs)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            calls.append(max_length)
            assert 0 < max_length <= 997
            output = self.decoder.decompress(data, max_length)
            assert len(output) <= max_length
            return output

        def __getattr__(self, name: str):
            return getattr(self.decoder, name)

    monkeypatch.setattr(zlib, "decompressobj", Meter)
    body = b"x" * (1024 * 1024)
    stream = Gunzip(io.BytesIO(gzip.compress(body)), len(body))
    assert b"".join(iter(lambda: stream.read(997), b"")) == body
    stream.finish()
    assert len(calls) > 1


def test_not_gzip_is_malformed():
    _fails(io.BytesIO(b"not a gzip file"))
