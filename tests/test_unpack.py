"""Extraction rules for an untrusted source archive."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

import pytest

from context_audit.tarstream import TarLimits
from context_audit.unpack import Limits, Unpacked, UnpackError, unpack
from tests.tar_build import entry, extension, github_archive, gzip_tar, header

_COMMENT = extension(b"g", (b"comment", b"0" * 40))
_WRAPPER = entry("w/", typeflag=b"5")
_LIMITS = Limits()


def _archive(*blocks: bytes) -> io.BytesIO:
    return io.BytesIO(gzip_tar(_COMMENT, *blocks))


def _dest(tmp_path: Path) -> Path:
    dest = tmp_path / "stage" / "dest"
    dest.mkdir(parents=True)
    return dest


def _tree(root: Path) -> dict[str, bytes | None]:
    return {
        path.relative_to(root).as_posix(): None if path.is_dir() else path.read_bytes()
        for path in sorted(root.rglob("*"))
    }


def _fails(
    stream: io.BytesIO, dest: Path, status: str = "archive-malformed", limits: Limits = _LIMITS
):
    with pytest.raises(UnpackError) as error:
        unpack(stream, dest, limits)
    assert error.value.status == status


def test_round_trip_with_fixed_modes(tmp_path: Path):
    dest = _dest(tmp_path)
    loose = {"mode": b"0004777\0", "uid": b"0000001\0", "mtime": b"00000000001\0"}
    result = unpack(
        _archive(
            entry("w/", typeflag=b"5", **loose),
            entry("w/SKILL.md", b"# skill\n", **loose),
            entry("w/docs/", typeflag=b"5", **loose),
            entry("w/docs/a.md", b"a" * 600, **loose),
            entry("w/deep/er/b.md", b"", **loose),
        ),
        dest,
    )
    assert result == Unpacked(files=3, skipped={})
    assert _tree(dest) == {
        "SKILL.md": b"# skill\n",
        "deep": None,
        "deep/er": None,
        "deep/er/b.md": b"",
        "docs": None,
        "docs/a.md": b"a" * 600,
    }
    for path in dest.rglob("*"):
        info = path.lstat()
        assert stat.S_IMODE(info.st_mode) == (0o700 if path.is_dir() else 0o600)
        assert info.st_mtime > 1_000_000
        assert info.st_uid == os.getuid()


def test_wrapper_is_stripped(tmp_path: Path):
    dest = _dest(tmp_path)
    archive = github_archive({"SKILL.md": b"x", "sub/a.md": b"y"}, wrapper="o-r-abc")
    assert unpack(io.BytesIO(archive), dest).files == 2
    assert _tree(dest) == {"SKILL.md": b"x", "sub": None, "sub/a.md": b"y"}


def test_two_wrappers_is_malformed(tmp_path: Path):
    dest = _dest(tmp_path)
    _fails(_archive(_WRAPPER, entry("w/a", b"1"), entry("v/b", b"2")), dest)


@pytest.mark.parametrize("typeflag", [b"0", b"2", b"3"])
def test_wrapper_only_member_must_be_a_directory(tmp_path: Path, typeflag: bytes):
    dest = _dest(tmp_path)
    _fails(_archive(entry("w", typeflag=typeflag)), dest)
    assert unpack(_archive(_WRAPPER), _dest(tmp_path / "ok")) == Unpacked(0, {})


def test_links_and_specials_counted_not_written(tmp_path: Path):
    dest = _dest(tmp_path)
    result = unpack(
        _archive(
            _WRAPPER,
            entry("w/sym", typeflag=b"2", linkname=b"/etc/passwd"),
            entry("w/hard", typeflag=b"1", linkname=b"w/a"),
            entry("w/chr", typeflag=b"3"),
            entry("w/blk", typeflag=b"4"),
            entry("w/fifo", typeflag=b"6"),
            entry("w/a", b"kept"),
        ),
        dest,
    )
    assert result == Unpacked(files=1, skipped={"link": 2, "special": 3})
    assert _tree(dest) == {"a": b"kept"}


_TRAVERSAL = [
    "/w/x",
    "/etc/x",
    "w/../x",
    "w/../../outside/x",
    "w/a/../../x",
    "w/./x",
    "w//x",
    "w/x/.",
    "w/x/..",
    "../outside/x",
    "./x",
    "",
]


@pytest.mark.parametrize("name", _TRAVERSAL)
def test_traversal_absolute_and_dot_components_malformed(tmp_path: Path, name: str):
    dest = _dest(tmp_path)
    _fails(_archive(_WRAPPER, entry(name, b"x")), dest)
    assert _tree(dest) == {}


def test_pax_path_override_is_judged_after_it_applies(tmp_path: Path):
    dest = _dest(tmp_path)
    override = extension(b"x", (b"path", b"w/../../x"))
    _fails(_archive(_WRAPPER, override, entry("w/safe", b"x")), dest)
    assert _tree(tmp_path) == {"stage": None, "stage/dest": None}


@pytest.mark.parametrize("typeflag", [b"0", b"5", b"2"])
def test_duplicate_member_malformed(tmp_path: Path, typeflag: bytes):
    dest = _dest(tmp_path)
    twice = entry("w/a", typeflag=typeflag)
    _fails(_archive(_WRAPPER, twice, twice), dest)


@pytest.mark.parametrize(
    "names, tree",
    [
        ([("w/a", b"0"), ("w/a/b", b"0")], {"a": b"first"}),
        ([("w/a/b", b"0"), ("w/a", b"0")], {"a": None, "a/b": b"first"}),
        ([("w/a/", b"5"), ("w/a", b"0")], {"a": None}),
        ([("w/a", b"0"), ("w/a/", b"5")], {"a": b"first"}),
        ([("w/a", b"2"), ("w/a/b", b"0")], {}),
    ],
)
def test_file_directory_conflicts_malformed(tmp_path: Path, names, tree):
    dest = _dest(tmp_path)
    (first, first_flag), (second, second_flag) = names
    body = b"first" if first_flag == b"0" else b""
    blocks = (entry(first, body, first_flag), entry(second, b"second" * (second_flag == b"0")))
    if second_flag != b"0":
        blocks = (blocks[0], entry(second, typeflag=second_flag))
    _fails(_archive(_WRAPPER, *blocks), dest)
    # The earlier member stands and nothing of the refused one was written.
    assert _tree(dest) == tree


def test_directory_listed_after_its_contents_is_accepted(tmp_path: Path):
    dest = _dest(tmp_path)
    result = unpack(_archive(_WRAPPER, entry("w/a/b", b"1"), entry("w/a/", typeflag=b"5")), dest)
    assert result.files == 1
    assert _tree(dest) == {"a": None, "a/b": b"1"}


@pytest.mark.parametrize(
    "first, second",
    [
        (("w/A", b"0"), ("w/a", b"0")),
        (("w/é", b"0"), ("w/é", b"0")),
        (("w/Dir/x", b"0"), ("w/dir/y", b"0")),
        (("w/Dir/", b"5"), ("w/dir/y", b"0")),
        (("w/Link", b"2"), ("w/link", b"0")),
        (("w/STRASSE", b"0"), ("w/straße", b"0")),
    ],
)
def test_case_and_nfc_collisions_malformed(tmp_path: Path, first, second):
    dest = _dest(tmp_path)
    _fails(_archive(_WRAPPER, entry(first[0], typeflag=first[1]), entry(second[0], b"x")), dest)
    second_leaf = second[0].rsplit("/", 1)[1]
    assert not any(path.name == second_leaf for path in dest.rglob("*"))


def test_large_file_counted_too_large_not_written(tmp_path: Path):
    dest = _dest(tmp_path)
    limits = Limits(file_bytes=10)
    result = unpack(
        _archive(_WRAPPER, entry("w/big", b"b" * 11), entry("w/ok", b"o" * 10)), dest, limits
    )
    assert result == Unpacked(files=1, skipped={"too-large": 1})
    assert _tree(dest) == {"ok": b"o" * 10}


def test_written_cap(tmp_path: Path):
    limits = Limits(written=12)
    assert unpack(
        _archive(_WRAPPER, entry("w/a", b"a" * 6), entry("w/b", b"b" * 6)),
        _dest(tmp_path / "one"),
        limits,
    ) == Unpacked(2, {})
    _fails(
        _archive(_WRAPPER, entry("w/a", b"a" * 6), entry("w/b", b"b" * 7)),
        _dest(tmp_path / "two"),
        "too-large",
        limits,
    )
    assert _tree(tmp_path / "two" / "stage" / "dest") == {"a": b"a" * 6}


def test_path_cap_counts_implicit_parents(tmp_path: Path):
    deep = entry("w/a/b/c/d", b"")
    # The wrapper, three implicit parents and the file make five paths.
    assert unpack(_archive(_WRAPPER, deep), _dest(tmp_path / "one"), Limits(paths=5)).files == 1
    dest = _dest(tmp_path / "two")
    _fails(_archive(_WRAPPER, deep), dest, "too-large", Limits(paths=4))
    assert _tree(dest) == {}
    dest = _dest(tmp_path / "three")
    blocks = [entry(f"w/{i}/x/y", b"") for i in range(3)]
    _fails(_archive(_WRAPPER, *blocks), dest, "too-large", Limits(paths=9))
    assert _tree(dest) == {
        "0": None,
        "0/x": None,
        "0/x/y": b"",
        "1": None,
        "1/x": None,
        "1/x/y": b"",
    }


def test_archive_without_members_is_malformed(tmp_path: Path):
    _fails(_archive(), _dest(tmp_path / "empty"))
    _fails(io.BytesIO(gzip_tar()), _dest(tmp_path / "bare"))
    assert unpack(_archive(_WRAPPER), _dest(tmp_path / "wrapper")) == Unpacked(0, {})


def test_every_open_refuses_links_and_every_file_is_new(tmp_path: Path, monkeypatch):
    calls: list[int] = []
    real_open = os.open

    def spy(path, flags, *args, **kwargs):
        calls.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    archive = _archive(_WRAPPER, entry("w/d/", typeflag=b"5"), entry("w/d/e/f", b"x"))
    assert unpack(archive, _dest(tmp_path)).files == 1
    creates = [flags for flags in calls if flags & os.O_CREAT]
    assert len(calls) >= 5 and len(creates) == 1
    assert all(flags & os.O_NOFOLLOW for flags in calls)
    assert all(flags & os.O_EXCL for flags in creates)


def test_payload_over_several_chunks_survives_short_writes(tmp_path: Path, monkeypatch):
    real_write = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real_write(fd, bytes(data[:7])))
    body = bytes(range(256)) * 1000 + b"tail"
    dest = _dest(tmp_path)
    assert (
        unpack(_archive(_WRAPPER, entry("w/big", body)), dest, Limits(file_bytes=len(body))).files
        == 1
    )
    assert (dest / "big").read_bytes() == body


class _Boom(Exception):
    pass


class _Raising(io.BytesIO):
    """A stream that raises `error` once its bytes run out."""

    def __init__(self, data: bytes, error: BaseException) -> None:
        super().__init__(data)
        self._error = error

    def read(self, size: int | None = -1, /) -> bytes:
        data = super().read(size)
        if not data:
            raise self._error
        return data


def test_stream_errors_keep_their_status(tmp_path: Path):
    bad_checksum = header("w/b", 0)[:148] + b"0000000\0" + header("w/b", 0)[156:]
    _fails(_archive(_WRAPPER, entry("w/a", b"1"), bad_checksum), _dest(tmp_path / "a"))
    _fails(
        _archive(_WRAPPER, entry("w/a", b"1")),
        _dest(tmp_path / "b"),
        "too-large",
        Limits(tar=TarLimits(members=1)),
    )
    _fails(io.BytesIO(b"not gzip"), _dest(tmp_path / "c"))

    truncated = gzip_tar(_COMMENT, _WRAPPER, entry("w/a", b"1" * 2000))[:-30]
    for error in (_Boom("marker"), OSError("from the stream")):
        with pytest.raises(type(error)) as caught:
            unpack(_Raising(truncated, error), _dest(tmp_path / type(error).__name__))
        assert caught.value is error


@pytest.mark.parametrize("planted", ["sub", "file"])
def test_existing_symlink_in_dest_is_not_followed(tmp_path: Path, planted: str):
    dest = _dest(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (dest / planted).symlink_to(outside / ("target" if planted == "file" else ""))
    _fails(
        _archive(_WRAPPER, entry("w/sub/x", b"1"), entry("w/file", b"2")), dest, "staging-failed"
    )
    assert list(outside.iterdir()) == []


_MALFORMED = [[entry(name, b"x")] for name in _TRAVERSAL] + [
    [extension(b"x", (b"path", b"w/../../outside/x")), entry("w/safe", b"x")],
    [entry("w/a", b"1"), entry("w/a", b"2")],
    [entry("w/a", b"1"), entry("w/a/b", b"2")],
    [entry("w/A", b"1"), entry("w/a", b"2")],
    [entry("w/l", typeflag=b"2", linkname=b"../outside"), entry("w/l/x", b"2")],
    [entry("w/a", b"1"), entry("v/../outside/x", b"2")],
]


def test_nothing_is_written_outside_dest(tmp_path: Path):
    for index, blocks in enumerate(_MALFORMED):
        root = tmp_path / str(index)
        dest = root / "dest"
        dest.mkdir(parents=True)
        outside = root / "outside"
        outside.mkdir()
        _fails(_archive(_WRAPPER, *blocks), dest)
        assert list(outside.iterdir()) == [], index
        assert sorted(path.name for path in root.iterdir()) == ["dest", "outside"], index
