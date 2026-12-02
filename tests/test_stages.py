import fcntl
import hashlib
import json
import os
import shutil
import stat
import time
from pathlib import Path, PurePosixPath

import pytest

from context_audit import stages, state
from context_audit.report import CANDIDATE_ID

COMMIT = "a" * 40
DAY = 24 * 60 * 60
MIB = 1024 * 1024


@pytest.fixture
def root(tmp_path):
    return state.ensure_state(tmp_path / "state")


def _publish(root, repo="repo", *, subpath="", size=0):
    candidate_id = stages.url_id("owner", repo, COMMIT, subpath)
    temp = stages.temp_tree(root)
    with (temp / "file").open("wb") as f:
        f.truncate(size)
    generation = stages.publish(
        root, candidate_id, temp, commit=COMMIT, subpath=subpath, skipped={}
    )
    return candidate_id, generation


def _at(stage_time, monkeypatch):
    monkeypatch.setattr(stages.time, "time", lambda: stage_time)


def _ids(root):
    return {p.name for p in (root / "candidates").iterdir() if CANDIDATE_ID.fullmatch(p.name)}


def test_directory_id_is_stable_and_lexical(tmp_path):
    original = tmp_path / "original"
    original.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(original, target_is_directory=True)
    abspath = os.path.abspath(alias)
    expected = "c-" + hashlib.sha256(f"dir\0{abspath}".encode()).hexdigest()[:16]
    assert stages.directory_id(abspath) == stages.directory_id(abspath) == expected
    assert stages.directory_id(abspath) != stages.directory_id(str(original))


def test_url_id_ignores_owner_and_repo_case():
    candidate_id = stages.url_id("Org", "Repo", COMMIT, "skills/foo")
    assert CANDIDATE_ID.fullmatch(candidate_id)
    assert candidate_id == stages.url_id("org", "repo", COMMIT, "skills/foo")
    assert candidate_id != stages.url_id("org", "repo", COMMIT, "skills/Foo")
    assert candidate_id != stages.url_id("org", "repo", COMMIT, "")
    assert candidate_id != stages.url_id("org", "repo", "b" * 40, "skills/foo")


def test_modes_are_owner_only(root, tmp_path):
    candidate_id, generation = stages.register_directory(root, str(tmp_path))
    assert stages.write_findings(root, candidate_id, generation, [])
    registered = root / "candidates" / candidate_id
    temp = stages.temp_tree(root)
    url_id = stages.url_id("owner", "repo", COMMIT, "")
    for path in (registered.parent, registered, temp.parent, temp):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    stages.publish(root, url_id, temp, commit=COMMIT, subpath="", skipped={})
    published, _, _ = stages.locate(root, url_id)
    for path in (published.parent, published):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    for path in (
        registered / "meta.json",
        registered / "findings.json",
        published.parent / "meta.json",
    ):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("other_owner", [False, True])
def test_candidates_dir_symlink_is_refused(root, tmp_path, monkeypatch, other_owner):
    candidates = root / "candidates"
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o755)
    if other_owner:
        candidates.mkdir(mode=0o755)
        monkeypatch.setattr(os, "getuid", lambda: candidates.stat().st_uid + 1)
    else:
        candidates.symlink_to(outside, target_is_directory=True)
    with pytest.raises((stages.StageError, state.StateError)):
        stages.register_directory(root, str(tmp_path))
    assert list(candidates.iterdir()) == []
    assert stat.S_IMODE(candidates.stat().st_mode) == 0o755


def test_publish_new_stage(root, monkeypatch):
    now = time.time()
    _at(now, monkeypatch)
    candidate_id = stages.url_id("owner", "repo", COMMIT, "skills/foo")
    relative_root = Path(os.path.relpath(root))
    temp = stages.temp_tree(relative_root)
    assert temp.is_absolute()
    assert temp.name == "tree" and temp.parent.parent.samefile(root / "candidates")
    prefix, token = temp.parent.name.split("-")
    assert prefix == ".tmp"
    assert len(token) == 16 and all(c in "0123456789abcdef" for c in token)
    (temp / "file").write_text("first", encoding="utf-8")
    generation = stages.publish(
        relative_root, candidate_id, temp, commit=COMMIT, subpath="skills/foo", skipped={"link": 2}
    )
    tree, subpath, meta = stages.locate(root, candidate_id)
    assert tree == root / "candidates" / candidate_id / "tree"
    assert subpath == PurePosixPath("skills/foo")
    assert (tree / "file").read_text(encoding="utf-8") == "first"
    assert not temp.parent.exists()
    assert len(generation) == 16 and all(c in "0123456789abcdef" for c in generation)
    assert meta == {
        "mode": "url",
        "root": None,
        "commit": COMMIT,
        "subpath": "skills/foo",
        "skipped": {"link": 2},
        "created": now,
        "generation": generation,
    }
    assert json.loads((tree.parent / "meta.json").read_bytes()) == meta


def test_publish_over_existing_stage_uses_the_fresh_extraction(root, monkeypatch):
    now = time.time()
    _at(now, monkeypatch)
    candidate_id, generation = _publish(root, size=10)
    records = [{"finding_id": "f", "file_digest": "original"}]
    assert stages.write_findings(root, candidate_id, generation, records)
    tree, _, original = stages.locate(root, candidate_id)
    (tree / "altered").touch()  # a cached tree changed after it was published
    _at(now + 1, monkeypatch)
    temp = stages.temp_tree(root)
    (temp / "replacement").touch()
    fresh = stages.publish(root, candidate_id, temp, commit=COMMIT, subpath="", skipped={})
    assert fresh != generation
    assert not temp.parent.exists()
    assert sorted(p.name for p in tree.iterdir()) == ["replacement"]
    assert stages.locate(root, candidate_id) == (
        tree, None, {**original, "created": now + 1, "generation": fresh},
    )  # fmt: skip
    assert stages.find_record(root, "f") is None
    assert not stages.write_findings(root, candidate_id, generation, records)


@pytest.mark.parametrize("metadata", ["invalid", "missing", "directory"])
def test_publish_replaces_stage_with_unusable_metadata(root, metadata):
    candidate_id, generation = _publish(root)
    tree, _, original = stages.locate(root, candidate_id)
    meta_path = tree.parent / "meta.json"
    if metadata == "missing":
        meta_path.unlink()
    elif metadata == "invalid":
        meta_path.write_text("{", encoding="utf-8")
    else:
        directory_meta = {**original, "mode": "directory", "root": str(root), "commit": None}
        meta_path.write_text(json.dumps(directory_meta), encoding="utf-8")

    temp = stages.temp_tree(root)
    (temp / "replacement").write_text("new content", encoding="utf-8")
    replacement = stages.publish(root, candidate_id, temp, commit=COMMIT, subpath="", skipped={})

    assert replacement != generation
    located, subpath, meta = stages.locate(root, candidate_id)
    assert located == tree and subpath is None
    assert meta["mode"] == "url" and meta["generation"] == replacement
    assert (located / "replacement").read_text(encoding="utf-8") == "new content"
    assert not (located / "file").exists()
    assert not temp.parent.exists()


@pytest.mark.parametrize("failed_rename", ["publish", "retire"])
def test_publish_failure_keeps_earlier_stage(root, monkeypatch, failed_rename):
    now = time.time()
    _at(now, monkeypatch)
    earlier_id, earlier_generation = _publish(root, "earlier", size=10)
    record = {"finding_id": "f"}
    assert stages.write_findings(root, earlier_id, earlier_generation, [record])
    original = stages.locate(root, earlier_id)
    _at(now + 8 * DAY, monkeypatch)
    candidate_id = stages.url_id("owner", "new", COMMIT, "")
    temp = stages.temp_tree(root)
    move = os.rename

    def move_or_fail(src, dst, **kwargs):
        if failed_rename == "publish" and Path(src).name == temp.parent.name:
            raise PermissionError("injected publish rename failure")
        if failed_rename == "retire" and Path(src).name == earlier_id:
            assert candidate_id in _ids(root)
            raise PermissionError("injected retirement rename failure")
        move(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", move_or_fail)
    with pytest.raises((stages.StageError, state.StateError)):
        stages.publish(root, candidate_id, temp, commit=COMMIT, subpath="", skipped={})
    assert not temp.parent.exists()
    assert _ids(root) == {earlier_id}
    assert stages.locate(root, earlier_id) == original
    assert stages.find_record(root, "f") == record


def test_write_findings_replaces_earlier_records(root, tmp_path, monkeypatch):
    now = time.time()
    _at(now, monkeypatch)
    candidate_id, generation = stages.register_directory(root, str(tmp_path))
    old = {"finding_id": "f", "file_digest": "old"}
    new = {"finding_id": "f", "file_digest": "new"}
    assert stages.write_findings(root, candidate_id, generation, [old, {"finding_id": "other"}])
    _at(now + 1, monkeypatch)
    again, generation = stages.register_directory(root, str(tmp_path))
    assert again == candidate_id
    assert stages.locate(root, candidate_id) == (
        tmp_path,
        None,
        {
            "mode": "directory",
            "root": str(tmp_path),
            "commit": None,
            "subpath": "",
            "skipped": {},
            "created": now + 1,
            "generation": generation,
        },
    )
    assert stages.find_record(root, "f") == old
    findings = root / "candidates" / candidate_id / "findings.json"
    original = findings.read_bytes()
    replace = os.replace

    def verify_replace(src, dst, **kwargs):
        if Path(dst).name == findings.name:
            temp = findings.parent / Path(src).name
            assert temp != findings
            assert findings.read_bytes() == original
            assert json.loads(temp.read_bytes()) == [new]
        replace(src, dst, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", verify_replace)
        assert stages.write_findings(root, candidate_id, generation, [new])
    assert stages.find_record(root, "f") == new
    assert stages.find_record(root, "other") is None
    assert stages.write_findings(root, candidate_id, generation, [])
    assert stages.find_record(root, "f") is None
    assert json.loads((root / "candidates" / candidate_id / "findings.json").read_bytes()) == []


def test_write_findings_refuses_a_stale_generation(root):
    candidate_id, old_generation = _publish(root)
    assert stages.forget(root, candidate_id)
    assert not stages.write_findings(root, candidate_id, old_generation, [{"finding_id": "stale"}])
    new_id, new_generation = _publish(root)
    assert new_id == candidate_id
    assert new_generation != old_generation
    record = {"finding_id": "f", "file_digest": "new"}
    assert stages.write_findings(root, new_id, new_generation, [record])
    assert not stages.write_findings(root, candidate_id, old_generation, [{"finding_id": "stale"}])
    assert stages.find_record(root, "f") == record
    assert stages.find_record(root, "stale") is None


def test_caps_hold_after_register_and_publish_and_spare_the_new_stage(root, tmp_path, monkeypatch):
    now = time.time()
    for i in range(20):
        _at(now + i, monkeypatch)
        stages.register_directory(root, str(tmp_path / f"dir-{i}"))
    oldest = stages.directory_id(str(tmp_path / "dir-0"))
    _at(now - 1, monkeypatch)
    registered, _ = stages.register_directory(root, str(tmp_path / "new"))
    assert len(_ids(root)) == 20
    assert registered in _ids(root)
    assert oldest not in _ids(root)

    published = []
    for i in range(5):
        _at(now + 20 + i, monkeypatch)
        candidate_id, _ = _publish(root, f"repo-{i}", size=100 * MIB)
        published.append(candidate_id)
    _at(now - 2, monkeypatch)
    newest, _ = _publish(root, "last", size=100 * MIB)
    assert _ids(root) == {newest, *published[1:]}


def test_find_record_prefers_newest_stage_and_ignores_garbage(root, tmp_path, monkeypatch):
    now = time.time()
    old = {"finding_id": "f", "file_digest": "old"}
    new = {"finding_id": "f", "file_digest": "new"}
    for i, data in enumerate(([old], [False, None, new], {"finding_id": "f"}, None)):
        _at(now + i, monkeypatch)
        candidate_id, _ = stages.register_directory(root, str(tmp_path / str(i)))
        path = root / "candidates" / candidate_id / "findings.json"
        path.write_text("{" if data is None else json.dumps(data), encoding="utf-8")
    assert stages.find_record(root, "f") == new
    assert stages.find_record(root, "missing") is None


def test_forget_then_locate_raises(root, tmp_path):
    candidate_id, _ = stages.register_directory(root, str(tmp_path))
    assert stages.forget(root, candidate_id)
    with pytest.raises(stages.StageError):
        stages.locate(root, candidate_id)
    assert not stages.forget(root, candidate_id)
    assert list((root / "candidates").iterdir()) == []


def test_forget_while_handle_open_does_not_raise(root, monkeypatch):
    candidate_id, _ = _publish(root)
    tree, _, _ = stages.locate(root, candidate_id)
    delete = shutil.rmtree

    def verify_delete(path, *, dir_fd=None):
        assert Path(path).name.startswith(".trash-")
        assert not tree.parent.exists()
        with (root / "lock").open("rb") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        delete(path, dir_fd=dir_fd)

    monkeypatch.setattr(shutil, "rmtree", verify_delete)
    fd = os.open(tree, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert stages.forget(root, candidate_id)
        with pytest.raises(FileNotFoundError):
            os.stat("file", dir_fd=fd)
    finally:
        os.close(fd)


@pytest.mark.parametrize("limit", ["age", "count", "size"])
def test_expire_by_age_count_and_size(root, tmp_path, monkeypatch, limit):
    now = time.time()
    if limit == "age":
        _at(now, monkeypatch)
        old, _ = stages.register_directory(root, str(tmp_path / "old"))
        _at(now + 1, monkeypatch)
        kept, _ = _publish(root)
        assert stages.expire(root, now + 7 * DAY + 1) == 1
        assert _ids(root) == {kept}
        return

    candidates = root / "candidates"
    _at(now, monkeypatch)
    old, _ = _publish(root)
    stage = candidates / old
    saved = tmp_path / "saved"
    count = 20 if limit == "count" else 5
    if limit == "count":
        stage.rename(saved)
    for i in range(count):
        _at(now + i + 1, monkeypatch)
        stages.register_directory(root, str(tmp_path / str(i)))
    if limit == "count":
        saved.rename(stage)
    else:
        # Grow the URL tree after publication to test expiry's independent size check.
        with (stage / "tree" / "file").open("wb") as f:
            f.truncate(500 * MIB + 1)
    assert stages.expire(root, now + count) == 1
    assert old not in _ids(root)
    assert len(_ids(root)) == count


def test_expire_removes_stale_temp_and_trash_only(root):
    now = int(time.time())
    candidate_id, _ = _publish(root)
    tree, _, _ = stages.locate(root, candidate_id)
    stale = stages.temp_tree(root).parent
    fresh = stages.temp_tree(root).parent
    trash = tree.parent.parent / ".trash-ffffffffffffffff"
    trash.mkdir()
    fresh_trash = tree.parent.parent / ".trash-1111111111111111"
    fresh_trash.mkdir()
    os.utime(fresh_trash, (now - 3600, now - 3600))
    unrelated = tree.parent.parent / "owner-file"
    unrelated.touch()
    for path in (stale, trash, unrelated):
        os.utime(path, (now - 3601, now - 3601))
    stages.expire(root, now)
    assert not stale.exists()
    assert not trash.exists()
    assert tree.exists() and fresh.exists() and fresh_trash.exists() and unrelated.exists()


@pytest.mark.parametrize("bad_meta", [None, b"{", b"[]", b"{}", b"\xff", "relative", 123])
def test_locate_rejects_malformed_meta(root, tmp_path, bad_meta):
    candidate_id, _ = stages.register_directory(root, str(tmp_path))
    path = root / "candidates" / candidate_id / "meta.json"
    if bad_meta is None:
        path.unlink()
    elif isinstance(bad_meta, bytes):
        path.write_bytes(bad_meta)
    else:
        meta = json.loads(path.read_bytes())
        meta["root"] = bad_meta
        path.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(stages.StageError):
        stages.locate(root, candidate_id)


def test_events_log_and_counters_untouched(root, tmp_path):
    candidate_id, generation = stages.register_directory(root, str(tmp_path))
    assert stages.write_findings(root, candidate_id, generation, [{"finding_id": "f"}])
    stages.find_record(root, "f")
    stages.locate(root, candidate_id)
    remote_id, _ = _publish(root)
    assert stages.forget(root, remote_id)
    temp = stages.temp_tree(root)
    stages.discard(temp)
    stages.discard(temp)
    stages.expire(root, time.time() + 8 * DAY)
    assert not (root / "events.jsonl").exists()
    assert not (root / "counters.json").exists()


def test_each_directory_registration_gets_a_fresh_generation(root, tmp_path):
    candidate_id, older = stages.register_directory(root, str(tmp_path))
    again, newer = stages.register_directory(root, str(tmp_path))
    assert again == candidate_id and newer != older
    assert stages.write_findings(root, candidate_id, newer, [{"finding_id": "new"}])
    # The older, slower run finishes last: its findings are not kept.
    assert not stages.write_findings(root, candidate_id, older, [{"finding_id": "old"}])
    assert stages.find_record(root, "new") == {"finding_id": "new"}
    assert stages.find_record(root, "old") is None


def test_oversized_meta_reads_as_invalid(root, tmp_path):
    candidate_id, _ = stages.register_directory(root, str(tmp_path))
    meta_path = root / "candidates" / candidate_id / "meta.json"
    meta = json.loads(meta_path.read_bytes())
    meta_path.write_text(json.dumps(meta) + " " * (64 * 1024), encoding="utf-8")
    with pytest.raises(stages.StageError):
        stages.locate(root, candidate_id)
    meta_path.write_text(json.dumps(meta) + " " * 100, encoding="utf-8")
    assert stages.locate(root, candidate_id)[2] == meta


def test_oversized_findings_read_as_absent(root, tmp_path):
    candidate_id, generation = stages.register_directory(root, str(tmp_path))
    record = {"finding_id": "f", "pad": "x" * 100}
    assert stages.write_findings(root, candidate_id, generation, [record])
    findings = root / "candidates" / candidate_id / "findings.json"
    findings.write_text(json.dumps([record]) + " " * (32 * MIB), encoding="utf-8")
    assert stages.find_record(root, "f") is None
    findings.write_text(json.dumps([record]), encoding="utf-8")
    assert stages.find_record(root, "f") == record


def test_findings_round_trip_at_the_limit_and_not_over_it(root, tmp_path, monkeypatch):
    candidate_id, generation = stages.register_directory(root, str(tmp_path))
    records = [{"finding_id": "f", "pad": "x" * 40}]
    size = len(json.dumps(records, separators=(",", ":")))
    monkeypatch.setattr(stages, "_FINDINGS_MAX_BYTES", size)
    assert stages.write_findings(root, candidate_id, generation, records)
    assert stages.find_record(root, "f") == records[0]
    bigger = [{"finding_id": "f", "pad": "x" * 41}]
    assert not stages.write_findings(root, candidate_id, generation, bigger)
    findings = root / "candidates" / candidate_id / "findings.json"
    assert json.loads(findings.read_bytes()) == []
    assert stages.find_record(root, "f") is None
