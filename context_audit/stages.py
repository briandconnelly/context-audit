"""Owner-only candidate stages and the finding records for each stage."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import time
from collections.abc import Generator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path, PurePosixPath

from . import state
from .report import CANDIDATE_ID
from .target import SHA, TargetError, _parse_subpath

_MAX_AGE = 7 * 24 * 60 * 60
_MAX_STAGES = 20
_MAX_BYTES = 500 * 1024 * 1024
_TEMP_MAX_AGE = 60 * 60
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_TOKEN = re.compile(r"[0-9a-f]{16}")
_META_MAX_BYTES = 64 * 1024
_FINDINGS_MAX_BYTES = 32 * 1024 * 1024
_META_KEYS = {"mode", "root", "commit", "subpath", "skipped", "created", "generation"}


class StageError(Exception):
    """A candidate stage is unusable or unavailable."""


def _id(*parts: str) -> str:
    data = "\0".join(parts).encode("utf-8", "surrogatepass")
    return "c-" + hashlib.sha256(data).hexdigest()[:16]


def directory_id(abspath: str) -> str:
    return _id("dir", abspath)


def url_id(owner: str, repo: str, commit: str, subpath: str) -> str:
    return _id("url", owner.lower(), repo.lower(), commit, subpath)


@contextmanager
def _store(root: Path, *, create: bool = False) -> Generator[int | None]:
    path = root / "candidates"
    if create:
        state.ensure_state(path)
    try:
        fd = os.open(path, _DIRECTORY)
    except FileNotFoundError:
        if create:
            raise StageError("candidate store disappeared") from None
        yield None
        return
    except OSError as e:
        raise StageError("cannot open candidate store") from e
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise StageError("candidate store is not owned by this user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(fd, 0o700)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _directory(parent: int, name: str) -> Generator[int]:
    fd = os.open(name, _DIRECTORY, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _info(parent: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _is_directory(info: os.stat_result | None) -> bool:
    return info is not None and stat.S_ISDIR(info.st_mode)


def _read_json(parent: int, name: str, max_bytes: int) -> object:
    """The JSON value in a regular file of at most max_bytes; None for anything else. It
    runs under the state lock, so it never reads more than max_bytes + 1."""
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent
        )
        with os.fdopen(fd, "rb") as f:
            if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                data = f.read(max_bytes + 1)
                if len(data) <= max_bytes:
                    return json.loads(data)
    except (OSError, ValueError, RecursionError):
        pass
    return None


def _write_json(parent: int, name: str, value: object) -> None:
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()
    temp = f"{name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temp, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temp, dir_fd=parent)


def _valid_meta(meta: object) -> bool:
    if not isinstance(meta, dict) or meta.keys() != _META_KEYS:
        return False
    created, generation = meta["created"], meta["generation"]
    if type(created) not in (int, float) or (type(created) is float and not math.isfinite(created)):
        return False
    if not isinstance(generation, str) or not _TOKEN.fullmatch(generation):
        return False
    root, commit, subpath, skipped = (meta[k] for k in ("root", "commit", "subpath", "skipped"))
    if meta["mode"] == "directory":
        return (
            isinstance(root, str)
            and "\0" not in root
            and os.path.isabs(root)
            and commit is None
            and subpath == ""
            and skipped == {}
        )
    if meta["mode"] != "url" or root is not None or not isinstance(commit, str):
        return False
    if not SHA.fullmatch(commit) or not isinstance(subpath, str) or not isinstance(skipped, dict):
        return False
    if subpath:
        try:
            _parse_subpath(subpath)
        except TargetError:
            return False
    return all(
        key in ("link", "special", "too-large", "unsupported-declaration")
        and type(count) is int
        and count >= 0
        for key, count in skipped.items()
    )


def _meta(stage: int) -> dict | None:
    meta = _read_json(stage, "meta.json", _META_MAX_BYTES)
    return meta if isinstance(meta, dict) and _valid_meta(meta) else None


def _new_temp(store: int) -> str:
    name = ".tmp-" + secrets.token_hex(8)
    os.mkdir(name, mode=0o700, dir_fd=store)
    return name


def _temp_parent(temp: Path) -> Path:
    parent = temp.parent
    if (
        not temp.is_absolute()
        or temp.name != "tree"
        or parent.parent.name != "candidates"
        or not parent.name.startswith(".tmp-")
        or not _TOKEN.fullmatch(parent.name[5:])
    ):
        raise StageError("invalid candidate temp")
    return parent


def _remove(store: int, name: str) -> None:
    with suppress(FileNotFoundError):
        if _is_directory(_info(store, name)):
            shutil.rmtree(name, dir_fd=store)
        else:
            os.unlink(name, dir_fd=store)


@contextmanager
def _changing(state_root: Path, store: int) -> Generator[list[str]]:
    trash: list[str] = []
    try:
        with state._locked(state_root):
            yield trash
    finally:
        for name in trash:
            # A failed deletion leaves detached trash for the next expiry.
            with suppress(OSError):
                _remove(store, name)


def _rename(store: int, old: str, new: str) -> None:
    os.rename(old, new, src_dir_fd=store, dst_dir_fd=store)


@contextmanager
def _retire(store: int, targets: list[str], trash: list[str]) -> Generator[set[str]]:
    moved: dict[str, str] = {}
    try:
        for name in targets:
            target = ".trash-" + secrets.token_hex(8)
            try:
                _rename(store, name, target)
            except FileNotFoundError:
                continue
            moved[name] = target
        yield set(moved)
    except BaseException:
        # Keep earlier stages intact if any rename or the final publish fails.
        for name, target in reversed(moved.items()):
            _rename(store, target, name)
        raise
    else:
        trash.extend(moved.values())


def _tree_size(stage: int) -> int:
    if not _is_directory(_info(stage, "tree")):
        return 0

    def fail(error: OSError) -> None:
        raise error

    size = 0
    for _, _, names, fd in os.fwalk("tree", dir_fd=stage, onerror=fail):
        for name in names:
            info = _info(fd, name)
            if info is not None and stat.S_ISREG(info.st_mode):
                size += info.st_size
    return size


def _expiry_targets(store: int, now: float, *, keep: str = "", temp: str = "") -> list[str]:
    expired, live, stale = [], [], []
    kept_size = 0
    for name in os.listdir(store):
        if name == temp:
            continue
        info = _info(store, name)
        if info is None:
            continue
        if name.startswith((".tmp-", ".trash-")):
            if info.st_mtime < now - _TEMP_MAX_AGE:
                stale.append(name)
        elif CANDIDATE_ID.fullmatch(name) and stat.S_ISDIR(info.st_mode):
            with _directory(store, name) as stage:
                meta = _meta(stage)
                created = meta["created"] if meta else info.st_mtime
                if name == keep:
                    kept_size = _tree_size(stage)
                elif created < now - _MAX_AGE:
                    expired.append(name)
                else:
                    live.append((created, name, _tree_size(stage)))
    if kept_size > _MAX_BYTES:
        raise StageError("candidate tree exceeds the store size limit")
    count = len(live) + bool(keep)
    size = sum(entry[2] for entry in live) + kept_size
    for _, name, tree_size in sorted(live):
        if count <= _MAX_STAGES and size <= _MAX_BYTES:
            break
        expired.append(name)
        count -= 1
        size -= tree_size
    return expired + stale


def _insert(store: int, name: str, candidate_id: str, now: float, trash: list[str]) -> None:
    replaced = [candidate_id] if _info(store, candidate_id) is not None else []
    with _retire(store, replaced, trash):
        _rename(store, name, candidate_id)
        try:
            with _retire(store, _expiry_targets(store, now, keep=candidate_id), trash):
                pass
        except BaseException:
            _rename(store, candidate_id, name)
            raise


def register_directory(state_root: Path, abspath: str) -> tuple[str, str]:
    candidate_id = directory_id(abspath)
    with _store(state_root, create=True) as store:
        assert store is not None
        with _changing(state_root, store) as trash:
            now = time.time()
            info = _info(store, candidate_id)
            if info is not None and not stat.S_ISDIR(info.st_mode):
                raise StageError("candidate stage is not a directory")
            name = candidate_id if info is not None else _new_temp(store)
            try:
                with _directory(store, name) as stage:
                    previous = _meta(stage)
                    if _info(stage, "tree") is not None or (
                        previous and previous["mode"] != "directory"
                    ):
                        raise StageError("candidate stage is not a directory registration")
                    # Every run gets its own generation, so an older run that finishes
                    # later cannot overwrite a newer run's findings.
                    generation = secrets.token_hex(8)
                    meta = {
                        "mode": "directory",
                        "root": abspath,
                        "commit": None,
                        "subpath": "",
                        "skipped": {},
                        "created": now,
                        "generation": generation,
                    }
                    if not _valid_meta(meta):
                        raise StageError("invalid directory registration")
                    if name == candidate_id:
                        targets = _expiry_targets(store, now, keep=candidate_id)
                        with _retire(store, targets, trash):
                            _write_json(stage, "meta.json", meta)
                    else:
                        _write_json(stage, "meta.json", meta)
                        _insert(store, name, candidate_id, now, trash)
            finally:
                if name != candidate_id:
                    _remove(store, name)
    return candidate_id, generation


def temp_tree(state_root: Path) -> Path:
    with _store(state_root, create=True) as store:
        assert store is not None
        with state._locked(state_root):
            name = _new_temp(store)
            try:
                with _directory(store, name) as temp:
                    os.mkdir("tree", mode=0o700, dir_fd=temp)
            except BaseException:
                _remove(store, name)
                raise
    return state_root.absolute() / "candidates" / name / "tree"


def publish(
    state_root: Path,
    candidate_id: str,
    temp: Path,
    *,
    commit: str,
    subpath: str,
    skipped: Mapping[str, int],
) -> str:
    parent = _temp_parent(temp)
    if parent.parent != state_root.absolute() / "candidates":
        raise StageError("candidate temp is outside the store")
    with _store(state_root) as store:
        if store is None:
            raise StageError("candidate store disappeared")
        try:
            with _changing(state_root, store) as trash:
                if not CANDIDATE_ID.fullmatch(candidate_id):
                    raise StageError("invalid candidate ID")
                now = time.time()
                info = _info(store, candidate_id)
                if info is not None and not stat.S_ISDIR(info.st_mode):
                    raise StageError("candidate stage is not a directory")
                # The fresh, validated extraction always replaces an existing stage, so a
                # cached tree that was altered never stands in for a new fetch.
                with _directory(store, parent.name) as stage:
                    if not _is_directory(_info(stage, "tree")):
                        raise StageError("candidate temp tree is unavailable")
                    generation = secrets.token_hex(8)
                    meta = {
                        "mode": "url",
                        "root": None,
                        "commit": commit,
                        "subpath": subpath,
                        "skipped": dict(skipped),
                        "created": now,
                        "generation": generation,
                    }
                    if not _valid_meta(meta):
                        raise StageError("invalid URL stage metadata")
                    _write_json(stage, "meta.json", meta)
                _insert(store, parent.name, candidate_id, now, trash)
                return generation
        finally:
            _remove(store, parent.name)


def discard(temp: Path) -> None:
    parent = _temp_parent(temp)
    root = parent.parent.parent
    with _store(root) as store:
        if store is not None:
            with _changing(root, store) as trash, _retire(store, [parent.name], trash):
                pass


def locate(state_root: Path, candidate_id: str) -> tuple[Path, PurePosixPath | None, dict]:
    if not CANDIDATE_ID.fullmatch(candidate_id):
        raise StageError("unknown candidate")
    with _store(state_root) as store:
        if store is None:
            raise StageError("unknown candidate")
        with state._locked(state_root):
            if not _is_directory(_info(store, candidate_id)):
                raise StageError("unknown candidate")
            with _directory(store, candidate_id) as stage:
                meta = _meta(stage)
                if meta is None:
                    raise StageError("invalid candidate metadata")
                if meta["mode"] == "directory":
                    return Path(meta["root"]), None, meta
                if not _is_directory(_info(stage, "tree")):
                    raise StageError("candidate tree is unavailable")
                tree = state_root.absolute() / "candidates" / candidate_id / "tree"
                subpath = PurePosixPath(meta["subpath"]) if meta["subpath"] else None
                return tree, subpath, meta


def write_findings(
    state_root: Path, candidate_id: str, generation: str, records: list[dict]
) -> bool:
    if not CANDIDATE_ID.fullmatch(candidate_id):
        return False
    with _store(state_root) as store:
        if store is None:
            return False
        with state._locked(state_root):
            if not _is_directory(_info(store, candidate_id)):
                return False
            with _directory(store, candidate_id) as stage:
                meta = _meta(stage)
                if meta is None or meta["generation"] != generation:
                    return False
                # The reader's limit, so what is written can be read back.
                size = len(json.dumps(records, ensure_ascii=True, separators=(",", ":")))
                if size > _FINDINGS_MAX_BYTES:
                    _write_json(stage, "findings.json", [])
                    return False
                _write_json(stage, "findings.json", records)
                return True


def find_record(state_root: Path, finding_id: str) -> dict | None:
    with _store(state_root) as store:
        if store is None:
            return None
        with state._locked(state_root):
            best: tuple[float, str] | None = None
            found = None
            for name in os.listdir(store):
                if not CANDIDATE_ID.fullmatch(name) or not _is_directory(_info(store, name)):
                    continue
                with _directory(store, name) as stage:
                    meta = _meta(stage)
                    if meta is None:
                        continue
                    rank = (meta["created"], name)
                    if best is not None and rank <= best:
                        continue
                    records = _read_json(stage, "findings.json", _FINDINGS_MAX_BYTES)
                    if isinstance(records, list):
                        for record in records:
                            if isinstance(record, dict) and record.get("finding_id") == finding_id:
                                best, found = rank, record
                                break
            return found


def forget(state_root: Path, candidate_id: str) -> bool:
    if not CANDIDATE_ID.fullmatch(candidate_id):
        return False
    with _store(state_root) as store:
        if store is None:
            return False
        with _changing(state_root, store) as trash:
            if not _is_directory(_info(store, candidate_id)):
                return False
            with _retire(store, [candidate_id], trash) as moved:
                return bool(moved)


def expire(state_root: Path, now: float | None = None) -> int:
    with _store(state_root) as store:
        if store is None:
            return 0
        with _changing(state_root, store) as trash:
            targets = _expiry_targets(store, time.time() if now is None else now)
            with _retire(store, targets, trash) as moved:
                return sum(CANDIDATE_ID.fullmatch(name) is not None for name in moved)
