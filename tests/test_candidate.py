import hashlib
import json
import os
import re
import time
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


def test_nested_commands_and_agents_are_entries(tmp_path):
    root = plugin(tmp_path)
    put(root, "commands/top.md")
    put(root, "commands/group/sub.md")
    put(root, "agents/a/b/deep.md")
    put(root, "agents/x.txt")
    assert rels(enum(root)) == {
        "commands/top.md": ("command", "entry"),
        "commands/group/sub.md": ("command", "entry"),
        "agents/a/b/deep.md": ("agent", "entry"),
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
    assert b.spent and b.entries == 0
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
    assert b.spent
    assert e.skipped.get("budget") == 1
    assert "SKILL.md" in rels(e)
    assert len(e.items) < 21


def test_item_budget_stops_walk(tmp_path):
    put(tmp_path, "SKILL.md", SKILL)
    for n in range(5):
        put(tmp_path, f"r/f{n}.md")
    b = budget(items=3)
    e = enum(tmp_path, b=b)
    assert len(e.items) == 3 and e.skipped == {"budget": 1} and b.spent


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
    b = RunBudget(deadline=time.monotonic() - 1)
    with Root(tmp_path, b) as r:
        for call in (
            lambda: r.read(PurePosixPath("SKILL.md")),
            lambda: r.listdir(PurePosixPath(".")),
        ):
            with pytest.raises(Skip) as s:
                call()
            assert s.value.reason == "budget"
    assert b.spent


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
