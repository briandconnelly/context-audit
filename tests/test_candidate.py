import hashlib
import json
import os
import re
import shutil
import time
import types
from pathlib import Path, PurePosixPath

import pytest

from context_audit import candidate, inventory
from context_audit.candidate import (
    CandidateError,
    Enumeration,
    Item,
    Root,
    RunBudget,
    Skip,
    enumerate_candidate,
    item_fields,
    read_item,
)
from context_audit.inventory import Source, fields_from_bytes, read_source

CID = "c-0123456789abcdef"
SKILL = "---\nname: demo\ndescription: Does a thing.\n---\nBody text.\n"


def budget(**kw) -> RunBudget:
    return RunBudget(deadline=time.monotonic() + 60, **kw)


def put(root: Path, rel: str, text: str = "x\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def plugin(root: Path, manifest: object | None = None, kind: str = ".claude-plugin") -> Path:
    put(root, f"{kind}/plugin.json", json.dumps({"name": "p"} if manifest is None else manifest))
    return root


def enum(path: Path, cid: str = CID, b: RunBudget | None = None, **kw) -> Enumeration:
    with Root(path, b or budget(), **kw) as r:
        return enumerate_candidate(r, cid)


def rels(e: Enumeration) -> dict[str, tuple[str, str]]:
    return {str(i.rel): (i.kind, i.role) for i in e.items}


def test_fields_from_bytes_matches_read_source(tmp_path):
    text = "---\nname: demo\ndescription: Does a thing.\nother: value\n---\nThe body.\n"
    put(tmp_path, "skills/demo/SKILL.md", text)
    path = tmp_path / "skills/demo/SKILL.md"
    src = Source("src-1", "skill", "demo", path, "discovered", "", root=tmp_path)
    fields, readable = read_source(src)
    assert readable
    assert fields == fields_from_bytes("src-1", "skill", text.encode())
    assert [(f.surface, f.locator, f.block) for f in fields] == [
        ("frontmatter", "frontmatter.description", 0),
        ("frontmatter", "frontmatter.unparsed", 1),
        ("skill", "body", 2),
    ]
    assert [f.text for f in fields] == ["Does a thing.", "name: demo\nother: value", "The body.\n"]


def test_root_rejects_symlinked_last_component(tmp_path):
    real = put(tmp_path, "real/SKILL.md", SKILL).parent
    (tmp_path / "link").symlink_to(real)
    with pytest.raises(CandidateError) as e:
        Root(tmp_path / "link", budget())
    assert e.value.reason == "not-a-directory"
    with pytest.raises(CandidateError):
        Root(tmp_path / "real" / "SKILL.md", budget())
    with pytest.raises(CandidateError):
        Root(tmp_path / "absent", budget())


def test_root_accepts_path_below_symlinked_parent(tmp_path):
    put(tmp_path, "real/cand/SKILL.md", SKILL)
    (tmp_path / "above").symlink_to(tmp_path / "real")
    assert enum(tmp_path / "above" / "cand").layout == "skill"


def test_root_subpath_refuses_link(tmp_path):
    put(tmp_path, "repo/skills/a/SKILL.md", SKILL)
    (tmp_path / "repo/alias").symlink_to(tmp_path / "repo/skills/a")
    assert enum(tmp_path / "repo", subpath=PurePosixPath("skills/a")).layout == "skill"
    for sub in ("alias", "skills/../skills/a", "skills/a/SKILL.md", "nope"):
        with pytest.raises(CandidateError) as e:
            Root(tmp_path / "repo", budget(), PurePosixPath(sub))
        assert e.value.reason == "not-a-directory"


def test_each_layout_detected(tmp_path):
    put(tmp_path / "s", "SKILL.md", SKILL)
    plugin(tmp_path / "c")
    plugin(tmp_path / "x", kind=".codex-plugin")
    assert enum(tmp_path / "s").layout == "skill"
    assert enum(tmp_path / "c").layout == "claude-plugin"
    assert enum(tmp_path / "x").layout == "codex-plugin"


def test_no_layout_and_ambiguous_layout_raise(tmp_path):
    put(tmp_path / "none", "README.md")
    (tmp_path / "dirmarker/SKILL.md").mkdir(parents=True)  # a marker counts only as a file
    plugin(put(tmp_path / "both", "SKILL.md", SKILL).parent)
    for name, reason in (
        ("none", "no-layout"),
        ("dirmarker", "no-layout"),
        ("both", "ambiguous-layout"),
    ):
        with pytest.raises(CandidateError) as e:
            enum(tmp_path / name)
        assert e.value.reason == reason


def test_skills_collection_without_manifest_is_no_layout(tmp_path):
    put(tmp_path, "skills/a/SKILL.md", SKILL)
    put(tmp_path, "skills/b/SKILL.md", SKILL)
    with pytest.raises(CandidateError) as e:
        enum(tmp_path)
    assert e.value.reason == "no-layout"


def test_marketplace_marker_alone_and_beside_a_plugin(tmp_path):
    put(tmp_path / "alone", ".claude-plugin/marketplace.json", "{}")
    with pytest.raises(CandidateError) as e:
        enum(tmp_path / "alone")
    assert e.value.reason == "no-layout"
    plugin(put(tmp_path / "both", ".claude-plugin/marketplace.json", "{}").parent.parent)
    e2 = enum(tmp_path / "both")
    assert e2.layout == "claude-plugin"
    assert e2.skipped == {"unsupported-declaration": 1}


def test_supporting_markdown_listed_with_role(tmp_path):
    put(tmp_path / "s", "SKILL.md", SKILL)
    put(tmp_path / "s", "refs/deep/extra.md")
    put(tmp_path / "s", "notes.txt")
    assert rels(enum(tmp_path / "s")) == {
        "SKILL.md": ("skill", "entry"),
        "refs/deep/extra.md": ("skill", "supporting"),
    }
    for kind in (".claude-plugin", ".codex-plugin"):
        root = plugin(tmp_path / kind, kind=kind)
        put(root, "skills/a/SKILL.md", SKILL)
        put(root, "skills/a/refs/extra.md")
        put(root, "skills/b/SKILL.md", SKILL)
        put(root, "skills/loose.md")
        assert rels(enum(root)) == {
            "skills/a/SKILL.md": ("skill", "entry"),
            "skills/a/refs/extra.md": ("skill", "supporting"),
            "skills/b/SKILL.md": ("skill", "entry"),
        }


def test_nested_commands_and_agents_are_supporting(tmp_path):
    root = plugin(tmp_path)
    put(root, "commands/top.md")
    put(root, "commands/group/sub.md")
    put(root, "agents/a/b/deep.md")
    put(root, "agents/x.txt")
    assert rels(enum(root)) == {
        "commands/top.md": ("command", "entry"),
        "commands/group/sub.md": ("command", "supporting"),
        "agents/a/b/deep.md": ("agent", "supporting"),
    }


def test_link_inside_root_is_skipped_not_followed(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, "refs/real.md")
    (tmp_path / "refs/alias.md").symlink_to(tmp_path / "refs/real.md")
    (tmp_path / "dirlink").symlink_to(tmp_path / "refs")
    e = enum(tmp_path)
    assert set(rels(e)) == {"SKILL.md", "refs/real.md"}
    assert e.skipped == {"link": 2}
    with Root(tmp_path, budget()) as r:
        with pytest.raises(Skip) as s:
            r.read(PurePosixPath("refs/alias.md"))
        assert s.value.reason == "link"
        with pytest.raises(Skip) as s:
            r.read(PurePosixPath("dirlink/real.md"))
        assert s.value.reason == "link"
        with pytest.raises(Skip) as s:
            r.listdir(PurePosixPath("dirlink"))
        assert s.value.reason == "link"


def test_fifo_is_skipped_as_special_without_blocking(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    os.mkfifo(tmp_path / "pipe.md")
    e = enum(tmp_path)
    assert e.skipped == {"special": 1}
    with Root(tmp_path, budget()) as r:
        assert ("pipe.md", "special") in r.listdir(PurePosixPath("."))
        with pytest.raises(Skip) as s:
            r.read(PurePosixPath("pipe.md"))
        assert s.value.reason == "special"


@pytest.mark.parametrize("key", ["commands", "agents", "skills", "hooks", "outputStyles"])
def test_unsupported_declarations_counted(tmp_path, key):
    root = plugin(tmp_path, {"name": "p", key: "./x"})
    assert enum(root).skipped == {"unsupported-declaration": 1}


@pytest.mark.parametrize("value", [7, 1.5, True, False, None])
def test_plugin_json_mcp_servers_of_another_type_is_malformed(tmp_path, value):
    # A wrong-shaped declaration must leave a count, or the report could read as complete.
    root = plugin(tmp_path, {"name": "p", "mcpServers": value})
    e = enum(root)
    assert e.mcp_servers == 0
    assert e.skipped == {"malformed": 1}


def test_plugin_json_not_an_object_is_malformed(tmp_path):
    root = plugin(tmp_path, [1, 2])
    e = enum(root)
    assert e.layout == "claude-plugin"
    assert e.skipped == {"malformed": 1}


@pytest.mark.parametrize(
    ("mcp", "manifest", "servers", "skipped"),
    [
        ({"mcpServers": {"a": {}, "b": {}}}, None, 2, {}),
        ({"a": {}, "b": {}, "c": {}}, None, 3, {}),
        ([{"a": {}}], None, 0, {"malformed": 1}),
        ("servers", None, 0, {"malformed": 1}),
        (None, None, 0, {}),
        ("not json", None, 0, {"malformed": 1}),
        ({"a": {}, "b": 1}, None, 0, {"malformed": 1}),
        (None, {"name": "p", "mcpServers": {"a": {}}}, 1, {}),
        (None, {"name": "p", "mcpServers": "./mcp.json"}, 0, {"unsupported-declaration": 1}),
        (None, {"name": "p", "mcpServers": ["./mcp.json"]}, 0, {"unsupported-declaration": 1}),
    ],
)
def test_mcp_shapes(tmp_path, mcp, manifest, servers, skipped):
    root = plugin(tmp_path, manifest)
    if mcp == "not json":
        put(root, ".mcp.json", "{nope")
    elif mcp is not None:
        put(root, ".mcp.json", json.dumps(mcp))
    e = enum(root)
    assert e.mcp_servers == servers
    assert e.skipped == skipped


def hooks(*hs: dict) -> str:
    return json.dumps({"hooks": {"Stop": [{"hooks": list(hs)}]}})


def test_hooks_malformed_command_only_and_prompt(tmp_path):
    bad = plugin(tmp_path / "bad")
    put(bad, "hooks/hooks.json", "[1]")
    e = enum(bad)
    assert e.skipped == {"malformed": 1}
    assert not e.command_hooks_present and not e.items

    cmd = plugin(tmp_path / "cmd")
    put(cmd, "hooks/hooks.json", hooks({"type": "command", "command": "true"}))
    e = enum(cmd)
    assert e.command_hooks_present and not e.items and e.skipped == {}

    pr = plugin(tmp_path / "pr")
    put(pr, "hooks/hooks.json", hooks({"type": "prompt", "prompt": "Check it."}))
    e = enum(pr)
    assert rels(e) == {"hooks/hooks.json": ("hook_prompt", "entry")}
    assert not e.command_hooks_present
    with Root(pr, budget()) as r:
        fields, _ = read_item(r, e.items[0])
    assert [(f.surface, f.text) for f in fields] == [("hook_prompt", "Check it.")]


def test_hook_of_another_type_is_unsupported_declaration(tmp_path):
    root = plugin(tmp_path)
    put(
        root,
        "hooks/hooks.json",
        hooks({"type": "http", "url": "u"}, {"type": "agent"}, {"type": "command", "command": "c"}),
    )
    e = enum(root)
    assert e.skipped == {"unsupported-declaration": 2}
    assert e.command_hooks_present


@pytest.mark.parametrize("kind", [".claude-plugin", ".codex-plugin"])
def test_symlinked_skills_dir_counts_link(tmp_path, kind):
    put(tmp_path, "elsewhere/a/SKILL.md", SKILL)
    root = plugin(tmp_path / "p", kind=kind)
    (root / "skills").symlink_to(tmp_path / "elsewhere")
    e = enum(root)
    assert e.items == () and e.skipped == {"link": 1}


@pytest.mark.parametrize("kind", ["skill", ".claude-plugin", ".codex-plugin"])
def test_mcp_json_link_counted_once_in_each_layout(tmp_path, kind):
    target = put(tmp_path, "real.json", json.dumps({"mcpServers": {"a": {}}}))
    root = tmp_path / "c"
    if kind == "skill":
        put(root, "SKILL.md", SKILL)
    else:
        plugin(root, kind=kind)
    (root / ".mcp.json").symlink_to(target)
    e = enum(root)
    assert e.skipped == {"link": 1} and e.mcp_servers == 0


@pytest.mark.parametrize("how", ["dir-link", "dir-special", "file-link"])
def test_linked_or_special_hooks_count_once(tmp_path, how):
    good = put(tmp_path, "real/hooks.json", hooks({"type": "prompt", "prompt": "p"}))
    root = plugin(tmp_path / "c")
    if how == "dir-link":
        (root / "hooks").symlink_to(good.parent)
    elif how == "dir-special":
        os.mkfifo(root / "hooks")
    else:
        (root / "hooks").mkdir()
        (root / "hooks/hooks.json").symlink_to(good)
    e = enum(root)
    expected = "special" if how == "dir-special" else "link"
    assert e.items == () and e.skipped == {expected: 1}


def test_root_claude_md_is_read_whole(tmp_path):
    root = plugin(tmp_path)
    text = "---\ndescription: hidden\n---\nBody.\n"
    put(root, "CLAUDE.md", text)
    put(root, "AGENTS.md", "Agents.\n")
    e = enum(root)
    assert rels(e) == {
        "CLAUDE.md": ("instruction_file", "entry"),
        "AGENTS.md": ("instruction_file", "entry"),
    }
    item = next(i for i in e.items if i.rel.name == "CLAUDE.md")
    with Root(root, budget()) as r:
        fields, _ = read_item(r, item)
    assert [(f.surface, f.locator, f.text, f.block) for f in fields] == [("skill", "body", text, 0)]


def test_listing_stops_at_a_small_entry_allowance_without_reading_the_rest(tmp_path, monkeypatch):
    big = tmp_path / "big"
    big.mkdir()
    for n in range(50):
        (big / f"f{n}").write_text("")
    pulled = []
    real = os.scandir

    class Counting:
        def __init__(self, it):
            self.it = it

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.it.close()

        def __iter__(self):
            return self

        def __next__(self):
            entry = next(self.it)
            pulled.append(entry.name)
            return entry

    monkeypatch.setattr(candidate.os, "scandir", lambda p: Counting(real(p)))
    b = budget(entries=5)
    with Root(tmp_path, b) as r, pytest.raises(Skip) as s:
        r.listdir(PurePosixPath("big"))
    assert s.value.reason == "budget"
    assert not b.spent and b.entries == 0  # stops the listing, does not block reads
    assert len(pulled) <= 6


def test_too_deep_and_too_many(tmp_path, monkeypatch):
    put(tmp_path, "SKILL.md", SKILL)
    deep = "/".join(f"d{n}" for n in range(14))
    put(tmp_path, f"{deep}/x.md")
    put(tmp_path, "d0/d1/ok.md")
    monkeypatch.setattr(inventory, "MAX_DIR_ENTRIES", 3)
    for n in range(4):
        put(tmp_path, f"crowd/f{n}.md")
    e = enum(tmp_path)
    assert e.skipped == {"too-deep": 1, "too-many": 1}
    assert set(rels(e)) == {"SKILL.md", "d0/d1/ok.md"}
    assert all(len(i.rel.parts) <= 13 for i in e.items)


def test_entry_budget_stops_walk_and_keeps_items(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    for n in range(20):
        put(tmp_path, f"zz/f{n:02}.md")
    b = budget(entries=8)
    e = enum(tmp_path, b=b)
    assert not b.spent  # the listing allowance stops enumeration, not reads
    assert e.skipped.get("budget") == 1
    assert "SKILL.md" in rels(e)
    assert len(e.items) < 21


def test_item_budget_stops_walk(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    for n in range(5):
        put(tmp_path, f"r/f{n}.md")
    b = budget(items=3)
    e = enum(tmp_path, b=b)
    assert len(e.items) == 3 and e.skipped == {"budget": 1} and not b.spent


def test_byte_budget_counts_manifests_and_item_bodies(tmp_path):
    root = plugin(tmp_path, {"name": "p", "pad": "y" * 80})
    manifest = (root / ".claude-plugin/plugin.json").stat().st_size
    put(root, "skills/a/SKILL.md", "a" * 100)
    b = budget()
    start = b.bytes
    e = enum(root, b=b)
    assert start - b.bytes == manifest
    with Root(root, b) as r:
        read_item(r, e.items[0])
    assert start - b.bytes == manifest + 100

    tight = budget(bytes=manifest + 50)
    e = enum(root, b=tight)
    assert tight.bytes == 50
    with Root(root, tight) as r, pytest.raises(Skip) as s:
        read_item(r, e.items[0])
    assert s.value.reason == "budget" and tight.spent
    assert tight.bytes == 0

    starved = budget(bytes=10)
    e = enum(root, b=starved)  # the manifest itself does not fit
    assert e.skipped == {"budget": 1} and starved.spent


def test_deadline_in_the_past_skips_as_budget(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    for call in (
        lambda r: r.read(PurePosixPath("SKILL.md")),
        lambda r: r.listdir(PurePosixPath(".")),
    ):
        b = RunBudget(deadline=time.monotonic() - 1)  # each call its own, unspent budget
        with Root(tmp_path, b) as r, pytest.raises(Skip) as s:
            call(r)
        assert s.value.reason == "budget"
        assert b.spent


class Clock:
    """A fake time.monotonic: 0.0 for the first `ok` calls, then far past any deadline."""

    def __init__(self, ok: int | None) -> None:
        self.ok, self.calls = ok, 0

    def __call__(self) -> float:
        self.calls += 1
        return 0.0 if self.ok is None or self.calls <= self.ok else 1e9


def _deadline_cases(monkeypatch, tmp_path, call):
    """Run call with the deadline crossing after each clock check in turn."""
    probe = Clock(None)
    monkeypatch.setattr(candidate.time, "monotonic", probe)
    with Root(tmp_path, RunBudget(deadline=1.0)) as r:
        call(r)
    assert probe.calls >= 3  # on entry, while working, and before returning
    for ok in range(probe.calls):
        b = RunBudget(deadline=1.0)
        monkeypatch.setattr(candidate.time, "monotonic", Clock(ok))
        with Root(tmp_path, b) as r, pytest.raises(Skip) as s:
            call(r)
        assert s.value.reason == "budget" and b.spent, ok


def test_deadline_checked_between_chunks_and_before_returning_a_read(tmp_path, monkeypatch):
    put(tmp_path, "big.md", "x" * 200_000)  # several 64 KiB chunks
    _deadline_cases(monkeypatch, tmp_path, lambda r: r.read(PurePosixPath("big.md")))


def test_deadline_checked_between_entries_and_before_returning_a_listing(tmp_path, monkeypatch):
    for n in range(3):
        put(tmp_path, f"d/f{n}")
    _deadline_cases(monkeypatch, tmp_path, lambda r: r.listdir(PurePosixPath("d")))


def test_read_skips(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, "big.md", "x" * 11)
    with Root(tmp_path, budget()) as r:
        with pytest.raises(Skip) as s:
            r.read(PurePosixPath("big.md"), max_bytes=10)
        assert s.value.reason == "too-large"
        assert r.read(PurePosixPath("big.md"), max_bytes=11) == b"x" * 11
        with pytest.raises(FileNotFoundError):
            r.read(PurePosixPath("absent.md"))


def test_read_item_digest_and_fields(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, "refs/extra.md", "---\ndescription: d\n---\nSupport.\n")
    e = enum(tmp_path)
    by = {str(i.rel): i for i in e.items}
    with Root(tmp_path, budget()) as r:
        fields, digest = read_item(r, by["SKILL.md"])
        assert digest == hashlib.sha256(SKILL.encode()).hexdigest()
        assert fields == fields_from_bytes(by["SKILL.md"].source_id, "skill", SKILL.encode())
        fields, _ = read_item(r, by["refs/extra.md"])
    sid = by["refs/extra.md"].source_id
    assert [(f.source_id, f.surface, f.locator, f.block) for f in fields] == [
        (sid, "skill", "body", 0)
    ]
    assert fields[0].text.startswith("---")
    assert item_fields(by["refs/extra.md"], b"") == []


def swap(tmp_path: Path, make) -> str:
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, "refs/extra.md")
    e = enum(tmp_path)
    item = next(i for i in e.items if i.role == "supporting")
    (tmp_path / "refs/extra.md").unlink()
    make(tmp_path / "refs/extra.md")
    with Root(tmp_path, budget()) as r, pytest.raises(Skip) as s:
        read_item(r, item)
    return s.value.reason


def test_file_swapped_for_link_after_enumeration_is_skip(tmp_path):
    target = put(tmp_path, "elsewhere.txt", "secret")
    assert swap(tmp_path / "c", lambda p: p.symlink_to(target)) == "link"


def test_file_swapped_for_fifo_after_enumeration_is_skip(tmp_path):
    assert swap(tmp_path, os.mkfifo) == "special"


def test_source_ids_are_16_hex_and_distinct_per_candidate(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, "refs/a.md")
    one = enum(tmp_path, cid="c-0000000000000001")
    two = enum(tmp_path, cid="c-0000000000000002")
    ids = [i.source_id for i in one.items]
    assert all(re.fullmatch(r"src-[0-9a-f]{16}", s) for s in ids)
    assert len(set(ids)) == len(ids)
    assert not set(ids) & {i.source_id for i in two.items}
    item = one.items[0]
    expected = hashlib.sha256(
        f"candidate\0c-0000000000000001\0{item.kind}\0{item.rel}".encode()
    ).hexdigest()[:16]
    assert item.source_id == "src-" + expected
    assert isinstance(item, Item)


def test_oversized_hooks_are_malformed_without_parsing(tmp_path, monkeypatch):
    # Each event key is within its own bound; together they exceed the summed cap.
    many = [{"type": "prompt", "prompt": "p"}] * 6_000
    doc = json.dumps({"hooks": {"E" * 200: [{"hooks": many}]}})
    root = plugin(tmp_path)
    put(root, "hooks/hooks.json", doc)
    called = []
    monkeypatch.setattr(candidate, "_hook_entries", lambda d: called.append(d) or ([], False))
    e = enum(root)
    assert e.skipped == {"malformed": 1} and e.items == () and not called


@pytest.mark.parametrize("later", ["oversized", "malformed", "no-prompts"])
def test_hook_file_changed_after_enumeration_is_skip_malformed(tmp_path, later):
    root = plugin(tmp_path)
    put(root, "hooks/hooks.json", hooks({"type": "prompt", "prompt": "p"}))
    (item,) = enum(root).items
    many = [{"type": "prompt", "prompt": "p"}] * 2_000
    text = {
        "oversized": json.dumps({"hooks": {"E" * 1_000: [{"hooks": many}]}}),
        "malformed": "[1]",
        "no-prompts": hooks({"type": "command", "command": "c"}),
    }[later]
    put(root, "hooks/hooks.json", text)
    with Root(root, budget()) as r, pytest.raises(Skip) as s:
        read_item(r, item)
    assert s.value.reason == "malformed"


def test_unlistable_marker_dir_cannot_hide_a_second_manifest(tmp_path, monkeypatch):
    root = plugin(tmp_path)
    put(root, ".codex-plugin/plugin.json", "{}")
    monkeypatch.setattr(inventory, "MAX_DIR_ENTRIES", 2)
    for n in range(3):
        put(root, f".codex-plugin/pad{n}")
    with pytest.raises(CandidateError) as e:
        enum(root)
    assert e.value.reason == "ambiguous-layout"


@pytest.mark.parametrize("how", ["link", "special", "unreadable"])
def test_marker_that_cannot_be_examined_rejects_the_layout(tmp_path, how):
    root = plugin(tmp_path / "c")
    other = put(tmp_path, "other.json", "{}")
    if how == "link":
        (root / ".codex-plugin").mkdir()
        (root / ".codex-plugin/plugin.json").symlink_to(other)
    elif how == "special":
        os.mkfifo(root / "SKILL.md")
    else:
        put(root, ".codex-plugin/plugin.json", "{}")
        (root / ".codex-plugin").chmod(0)
    try:
        with pytest.raises(CandidateError) as e:
            enum(root)
    finally:
        if how == "unreadable":
            (root / ".codex-plugin").chmod(0o755)
    assert e.value.reason == "no-layout"


def test_file_grown_since_fstat_is_budget_not_complete(tmp_path, monkeypatch):
    put(tmp_path, "SKILL.md", "x" * 20)
    real = os.fstat

    def shrunk(fd):
        info = real(fd)
        return types.SimpleNamespace(st_mode=info.st_mode, st_size=10)

    monkeypatch.setattr(candidate.os, "fstat", shrunk)
    b = budget(bytes=10)
    with Root(tmp_path, b) as r, pytest.raises(Skip) as s:
        r.read(PurePosixPath("SKILL.md"))
    assert s.value.reason == "budget" and b.spent


def test_entries_vanished_after_listing_count_unreadable(tmp_path, monkeypatch):
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, "gone/a.md")
    put(tmp_path, ".mcp.json", "{}")
    real = Root.listdir

    def racing(self, rel):
        listing = real(self, rel)
        if rel == PurePosixPath("."):
            shutil.rmtree(tmp_path / "gone")
            (tmp_path / ".mcp.json").unlink()
        return listing

    monkeypatch.setattr(Root, "listdir", racing)
    e = enum(tmp_path)
    assert e.skipped == {"unreadable": 2}
    assert set(rels(e)) == {"SKILL.md"}


def test_bad_subpath_leaks_no_descriptor(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    before = len(os.listdir("/dev/fd"))
    for _ in range(20):
        with pytest.raises(CandidateError):
            Root(tmp_path, budget(), PurePosixPath("../x"))
    assert len(os.listdir("/dev/fd")) == before


def test_root_replaced_while_open_still_reads_the_original(tmp_path):
    put(tmp_path, "c/SKILL.md", "original\n")
    with Root(tmp_path / "c", budget()) as r:
        (tmp_path / "c").rename(tmp_path / "moved")
        put(tmp_path, "c/SKILL.md", "impostor\n")
        assert r.read(PurePosixPath("SKILL.md")) == b"original\n"
        assert r.listdir(PurePosixPath(".")) == [("SKILL.md", "file")]
        assert (tmp_path / "c/SKILL.md").read_text() == "impostor\n"


def test_read_never_asks_for_more_than_the_bytes_left(tmp_path, monkeypatch):
    put(tmp_path, "SKILL.md", "y" * 200_000)
    b = budget(bytes=150_000)
    asked = []
    real = os.read

    def metered(fd, n):
        asked.append(n)
        assert n <= b.bytes
        return real(fd, n)

    monkeypatch.setattr(candidate.os, "read", metered)
    with Root(tmp_path, b) as r, pytest.raises(Skip):
        r.read(PurePosixPath("SKILL.md"))
    assert len(asked) >= 3 and b.bytes == 0


def test_depth_boundary(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    twelve = "/".join(f"d{n}" for n in range(1, 13))
    put(tmp_path, f"{twelve}/ok.md")
    assert set(rels(enum(tmp_path))) == {"SKILL.md", f"{twelve}/ok.md"}
    put(tmp_path, f"{twelve}/d13/no.md")
    e = enum(tmp_path)
    assert set(rels(e)) == {"SKILL.md", f"{twelve}/ok.md"}
    assert e.skipped == {"too-deep": 1}


def test_markdown_suffix_matched_in_any_case_markers_exact(tmp_path):
    plugin(tmp_path)
    put(tmp_path, "skills/a/SKILL.md", SKILL)
    put(tmp_path, "skills/a/Notes.Md")
    put(tmp_path, "skills/b/skill.md")
    put(tmp_path, "commands/GO.MD")
    put(tmp_path, "claude.md")
    e = enum(tmp_path)
    assert rels(e) == {
        "skills/a/SKILL.md": ("skill", "entry"),
        "skills/a/Notes.Md": ("skill", "supporting"),
        "skills/b/skill.md": ("skill", "supporting"),
        "commands/GO.MD": ("command", "supporting"),
    }
    assert e.other_files == 1  # claude.md: no rule for it at the plugin root


def test_other_files_counted_in_walked_dirs_and_unruled_plugin_entries(tmp_path):
    plugin(tmp_path)
    put(tmp_path, "skills/a/SKILL.md", SKILL)
    put(tmp_path, "skills/a/run.py")
    put(tmp_path, "skills/loose.txt")
    put(tmp_path, "commands/c.md")
    put(tmp_path, "commands/c.sh")
    put(tmp_path, "output-styles/s.md")
    put(tmp_path, "output-styles/t.md")
    put(tmp_path, "README.md")
    put(tmp_path, "hooks/hooks.json", "{}")
    put(tmp_path, ".mcp.json", "{}")
    e = enum(tmp_path)
    # run.py, loose.txt, c.sh, and the top-level output-styles (once) and README.md
    assert e.other_files == 5


def test_codex_plugin_counts_claude_only_folders_as_other(tmp_path):
    plugin(tmp_path, kind=".codex-plugin")
    put(tmp_path, "commands/c.md")
    put(tmp_path, "CLAUDE.md")
    e = enum(tmp_path)
    assert e.items == () and e.other_files == 2


def test_skill_layout_does_not_count_its_manifests(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    put(tmp_path, ".mcp.json", "{}")
    put(tmp_path, "data.json", "{}")
    assert enum(tmp_path).other_files == 1


def test_long_hook_event_key_is_malformed(tmp_path):
    plugin(tmp_path)
    doc = {"hooks": {"E" * 201: [{"hooks": [{"type": "prompt", "prompt": "Hi."}]}]}}
    put(tmp_path, "hooks/hooks.json", json.dumps(doc))
    e = enum(tmp_path)
    assert e.items == () and e.skipped == {"malformed": 1}
    doc = {"hooks": {"E" * 200: [{"hooks": [{"type": "prompt", "prompt": "Hi."}]}]}}
    put(tmp_path, "hooks/hooks.json", json.dumps(doc))
    assert len(enum(tmp_path).items) == 1


def test_ruled_top_level_names_of_the_wrong_type_are_other_files(tmp_path):
    plugin(tmp_path)
    put(tmp_path, "skills/a/SKILL.md", SKILL)
    put(tmp_path, "commands", "not a folder\n")
    put(tmp_path, "agents", "not a folder\n")
    (tmp_path / "CLAUDE.md").mkdir()
    e = enum(tmp_path)
    assert e.other_files == 3
    assert set(rels(e)) == {"skills/a/SKILL.md"}
