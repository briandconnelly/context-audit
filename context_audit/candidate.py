"""Walk a candidate: a skill or plugin directory that no host has installed.

The directory may have been built by an attacker. It is opened once, as given, with
O_NOFOLLOW, and every later listing and read walks from that pinned handle one component
at a time with O_NOFOLLOW, so no link is ever followed, even one whose target lies inside
the candidate. A leaf is opened with O_NONBLOCK and checked as a regular file on the open
handle. Every listing and read is charged, while it happens, to one `RunBudget`.
"""

from __future__ import annotations

import hashlib
import os
import stat
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from context_audit import inventory
from context_audit.inventory import DEFAULT_MAX_BYTES, _hook_entries, _json, fields_from_bytes
from context_audit.text import Field

MAX_DEPTH = 12  # directory levels below the candidate root; deeper is "too-deep"
MAX_HOOK_LOCATOR_CHARS = 1_000_000  # event-key characters x hooks, before hooks are parsed
MAX_HOOK_EVENT_CHARS = 200  # a longer event key is part of every locator of its prompts
_MARKERS = {
    "skill": PurePosixPath("SKILL.md"),
    "claude-plugin": PurePosixPath(".claude-plugin/plugin.json"),
    "codex-plugin": PurePosixPath(".codex-plugin/plugin.json"),
}
_MARKETPLACE = PurePosixPath(".claude-plugin/marketplace.json")
_UNSUPPORTED_KEYS = ("commands", "agents", "skills", "hooks", "outputStyles")
_HOOKS = PurePosixPath("hooks/hooks.json")
_DOT = PurePosixPath(".")
# Top-level entries of a plugin root that the walker has a rule for, by layout; the rest
# are counted in `other_files`. A ruled name of another type (say, a regular file named
# `skills`) is not read either, so it is counted too; a link or special entry under a
# ruled name is counted as skipped instead.
_PLUGIN_RULES = {
    "claude-plugin": {
        ".claude-plugin": "dir", ".mcp.json": "file", "skills": "dir", "commands": "dir",
        "agents": "dir", "hooks": "dir", "CLAUDE.md": "file", "AGENTS.md": "file",
    },
    "codex-plugin": {
        ".codex-plugin": "dir", ".claude-plugin": "dir", ".mcp.json": "file", "skills": "dir",
    },
}  # fmt: skip


def _unread_top(layout: str, name: str, typ: str) -> bool:
    want = _PLUGIN_RULES[layout].get(name)
    return want is None or (typ != want and typ in ("file", "dir"))


def _is_markdown(name: str) -> bool:
    return name.lower().endswith(".md")


class CandidateError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # a member of report.VET_LAYOUT_ERRORS


class Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # a member of report.VET_SKIP_REASONS


@dataclass
class RunBudget:
    deadline: float  # time.monotonic() value
    entries: int = 20_000
    bytes: int = 20_000_000
    items: int = 2_000
    # Set once the byte allowance or the deadline is hit; it blocks every later read. The
    # item and entry allowances only stop enumeration (counted "budget" in `skipped`).
    spent: bool = False


@dataclass(frozen=True)
class Item:
    source_id: str
    kind: str  # "skill" | "command" | "agent" | "hook_prompt" | "instruction_file"
    role: str  # "entry" | "supporting"
    name: str  # third-party text
    rel: PurePosixPath  # relative to the candidate root


@dataclass(frozen=True)
class Enumeration:
    layout: str
    items: tuple[Item, ...]
    skipped: dict[str, int]  # reason -> count
    command_hooks_present: bool
    mcp_servers: int
    other_files: int = 0  # files seen and not read, and unruled plugin top-level entries


def _source_id(candidate_id: str, kind: str, rel: PurePosixPath) -> str:
    key = "\0".join(("candidate", candidate_id, kind, str(rel)))
    return "src-" + hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _component_skip(name: str, dir_fd: int) -> Exception:
    """Why `name` in dir_fd could not be opened: FileNotFoundError or a Skip."""
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return FileNotFoundError(name)
    except OSError:
        return Skip("unreadable")
    if stat.S_ISLNK(info.st_mode):
        return Skip("link")
    if stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode):
        return Skip("unreadable")
    return Skip("special")


def _open_at(name: str, flags: int, dir_fd: int) -> int:
    try:
        return os.open(name, flags | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        raise _component_skip(name, dir_fd) from None


def _parts(rel: PurePosixPath) -> tuple[str, ...]:
    if rel.is_absolute() or any(p in ("", ".", "..") for p in rel.parts):
        raise ValueError("not a plain relative path")
    return rel.parts


class Root:
    """A pinned handle on an untrusted directory. A context manager."""

    def __init__(self, path: Path, budget: RunBudget, subpath: PurePosixPath | None = None) -> None:
        self.budget = budget
        self.name = path.name
        try:
            parts = () if subpath is None else _parts(subpath)
        except ValueError:
            raise CandidateError("not-a-directory") from None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            raise CandidateError("not-a-directory") from None
        if parts:
            try:
                for part in parts:
                    try:
                        nxt = _open_at(part, os.O_RDONLY | os.O_DIRECTORY, fd)
                    finally:
                        os.close(fd)
                    fd = nxt
                    self.name = part
            except (Skip, OSError):
                raise CandidateError("not-a-directory") from None
        self._fd = fd

    def __enter__(self) -> Root:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def _check(self) -> None:
        if self.budget.spent:
            self._spend()
        self._tick()

    def _tick(self) -> None:
        """Spend the budget once the deadline has passed."""
        if time.monotonic() > self.budget.deadline:
            self._spend()

    def _spend(self) -> None:
        self.budget.spent = True
        raise Skip("budget")

    def _dir(self, parts: tuple[str, ...]) -> int:
        """A new handle on the directory `parts` below the root, without following links."""
        fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=self._fd)  # own offset
        for part in parts:
            try:
                nxt = _open_at(part, os.O_RDONLY | os.O_DIRECTORY, fd)
            finally:
                os.close(fd)
            fd = nxt
        return fd

    def read(self, rel: PurePosixPath, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
        self._check()
        parts = _parts(rel)
        parent = self._dir(parts[:-1])
        try:
            fd = _open_at(parts[-1], os.O_RDONLY | os.O_NONBLOCK, parent)
        finally:
            os.close(parent)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise Skip("special")
            if info.st_size > max_bytes:
                raise Skip("too-large")
            want = max_bytes + 1
            ask = min(want, self.budget.bytes)
            chunks, got = [], 0
            while got < ask:
                try:
                    chunk = os.read(fd, min(ask - got, 1 << 16))
                except OSError:
                    raise Skip("unreadable") from None
                if not chunk:
                    break
                self.budget.bytes -= len(chunk)
                chunks.append(chunk)
                got += len(chunk)
                self._tick()
        finally:
            os.close(fd)
        if got > max_bytes:
            raise Skip("too-large")
        if ask < want and got == ask:
            # Capped by the budget and filled: the file may hold more (it may have grown
            # since fstat), and reading on would ask for more than is left.
            self._spend()
        self._tick()
        return b"".join(chunks)

    def probe(self, rel: PurePosixPath) -> bool:
        """Whether rel is a regular file, without following any link. False when it does
        not exist or is a directory; FileNotFoundError never escapes. Skip when it is a
        link, special or cannot be examined."""
        self._check()
        parts = _parts(rel)
        try:
            parent = self._dir(parts[:-1])
        except FileNotFoundError:
            return False
        try:
            info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return False
        except OSError:
            raise Skip("unreadable") from None
        finally:
            os.close(parent)
        if stat.S_ISLNK(info.st_mode):
            raise Skip("link")
        if stat.S_ISDIR(info.st_mode):
            return False
        if not stat.S_ISREG(info.st_mode):
            raise Skip("special")
        return True

    def listdir(self, rel: PurePosixPath) -> list[tuple[str, str]]:
        self._check()
        fd = self._dir(() if rel == _DOT else _parts(rel))
        found: list[tuple[str, str]] = []
        try:
            with os.scandir(fd) as it:
                for entry in it:
                    self._tick()
                    if self.budget.entries <= 0:
                        raise Skip("budget")  # stops enumeration; reads go on
                    self.budget.entries -= 1
                    if len(found) >= inventory.MAX_DIR_ENTRIES:
                        raise Skip("too-many")
                    if entry.is_symlink():
                        kind = "link"
                    elif entry.is_dir(follow_symlinks=False):
                        kind = "dir"
                    elif entry.is_file(follow_symlinks=False):
                        kind = "file"
                    else:
                        kind = "special"
                    found.append((entry.name, kind))
        except OSError:
            raise Skip("unreadable") from None
        finally:
            os.close(fd)
        self._tick()
        return sorted(found)


class _Walker:
    def __init__(self, root: Root, candidate_id: str) -> None:
        self.root = root
        self.candidate_id = candidate_id
        self.items: list[Item] = []
        self.skipped: Counter[str] = Counter()
        self.command_hooks = False
        self.mcp_servers = 0
        self.other_files = 0

    def item(self, kind: str, role: str, name: str, rel: PurePosixPath) -> None:
        budget = self.root.budget
        if budget.items <= 0:
            raise Skip("budget")  # stops enumeration; reads go on
        budget.items -= 1
        sid = _source_id(self.candidate_id, kind, rel)
        self.items.append(Item(sid, kind, role, name, rel))

    # `seen`: the path was in a listing already, or is the manifest that set the layout,
    # so its absence now is a change under the walk, counted "unreadable".
    def listdir(self, rel: PurePosixPath, seen: bool = True) -> list[tuple[str, str]] | None:
        try:
            return self.root.listdir(rel)
        except FileNotFoundError:
            if seen:
                self.skipped["unreadable"] += 1
            return None
        except Skip as e:
            if e.reason == "budget":
                raise
            self.skipped[e.reason] += 1
            return None

    def read(self, rel: PurePosixPath, seen: bool = True) -> bytes | None:
        try:
            return self.root.read(rel)
        except FileNotFoundError:
            if seen:
                self.skipped["unreadable"] += 1
            return None
        except Skip as e:
            if e.reason == "budget":
                raise
            self.skipped[e.reason] += 1
            return None

    def markdown(
        self,
        rel: PurePosixPath,
        kind: str,
        role: str,
        listing: list[tuple[str, str]] | None = None,
        exclude: frozenset[str] = frozenset(),
    ) -> None:
        """Every Markdown file below rel, at any depth, as items of `kind` and `role`;
        every other regular file is counted in `other_files`."""
        if listing is None:
            listing = self.listdir(rel)
        for name, typ in listing or []:
            below = rel / name
            if typ in ("link", "special"):
                self.skipped[typ] += 1
            elif typ == "dir":
                if len(below.parts) > MAX_DEPTH:
                    self.skipped["too-deep"] += 1
                else:
                    self.markdown(below, kind, role)
            elif name in exclude:
                pass
            elif _is_markdown(name):
                self.item(kind, role, PurePosixPath(name).stem, below)
            else:
                self.other_files += 1

    def components(self, folder: str, kind: str) -> None:
        """Commands or agents: the files directly in the folder whose names end in exactly
        `.md` are entry points, as the installed inventory reads them; every other Markdown
        file below it is scanned as supporting material."""
        for name, typ in self.listdir(PurePosixPath(folder)) or []:
            below = PurePosixPath(folder, name)
            if typ in ("link", "special"):
                self.skipped[typ] += 1
            elif typ == "dir":
                if len(below.parts) > MAX_DEPTH:
                    self.skipped["too-deep"] += 1
                else:
                    self.markdown(below, kind, "supporting")
            elif name.endswith(".md"):
                self.item(kind, "entry", PurePosixPath(name).stem, below)
            elif _is_markdown(name):
                self.item(kind, "supporting", PurePosixPath(name).stem, below)
            else:
                self.other_files += 1

    def odd(self, top: dict[str, str], name: str) -> bool:
        """Count a top-level link or special file the walker would have read."""
        typ = top.get(name)
        if typ in ("link", "special"):
            self.skipped[typ] += 1
            return True
        return False

    def skills(self, top: dict[str, str]) -> None:
        if self.odd(top, "skills") or top.get("skills") != "dir":
            return
        for name, typ in self.listdir(PurePosixPath("skills")) or []:
            rel = PurePosixPath("skills", name)
            if typ in ("link", "special"):
                self.skipped[typ] += 1
            elif typ == "file":
                self.other_files += 1
            elif typ == "dir":
                listing = self.listdir(rel)
                if listing is None:
                    continue
                if ("SKILL.md", "file") in listing:
                    self.item("skill", "entry", name, rel / "SKILL.md")
                self.markdown(rel, "skill", "supporting", listing, frozenset({"SKILL.md"}))

    def manifest(self, rel: PurePosixPath) -> None:
        data = self.read(rel)
        if data is None:
            return
        doc = _json(data)
        if not isinstance(doc, dict):
            self.skipped["malformed"] += 1
            return
        for key in _UNSUPPORTED_KEYS:
            if key in doc:
                self.skipped["unsupported-declaration"] += 1
        servers = doc.get("mcpServers")
        if isinstance(servers, dict):
            self.mcp_servers += len(servers)
        elif isinstance(servers, (str, list)):
            self.skipped["unsupported-declaration"] += 1
        elif "mcpServers" in doc:
            self.skipped["malformed"] += 1  # a number, boolean or null declares nothing usable

    def mcp(self, top: dict[str, str]) -> None:
        if top.get(".mcp.json") != "file":
            return
        data = self.read(PurePosixPath(".mcp.json"))
        if data is None:
            return
        doc = _json(data)
        if isinstance(doc, dict) and isinstance(doc.get("mcpServers"), dict):
            self.mcp_servers += len(doc["mcpServers"])
        elif (
            isinstance(doc, dict)
            and "mcpServers" not in doc
            and all(isinstance(v, dict) for v in doc.values())
        ):
            self.mcp_servers += len(doc)
        else:
            self.skipped["malformed"] += 1

    def hooks(self, top: dict[str, str]) -> None:
        if "hooks" not in top:
            return
        data = self.read(_HOOKS, seen=False)
        if data is None:
            return
        doc, dropped = _bounded_events(_json(data))
        if dropped:
            self.skipped["malformed"] += dropped
        if not _hooks_bounded(doc):
            self.skipped["malformed"] += 1
            return
        prompts, commands = _hook_entries(doc)
        if prompts is None:
            self.skipped["malformed"] += 1
            return
        self.command_hooks = self.command_hooks or commands
        assert isinstance(doc, dict)
        for groups in doc["hooks"].values():
            for group in groups:
                for hook in group["hooks"]:
                    if hook.get("type") not in ("prompt", "command"):
                        self.skipped["unsupported-declaration"] += 1
        if prompts:
            self.item("hook_prompt", "entry", "hooks", _HOOKS)


def _bounded_events(doc: object) -> tuple[object, int]:
    """doc without the hook events whose key is over MAX_HOOK_EVENT_CHARS (a key is part
    of every locator of its prompts), and how many were dropped."""
    if not isinstance(doc, dict) or not isinstance(doc.get("hooks"), dict):
        return doc, 0
    kept = {k: v for k, v in doc["hooks"].items() if len(str(k)) <= MAX_HOOK_EVENT_CHARS}
    return {**doc, "hooks": kept}, len(doc["hooks"]) - len(kept)


def _hooks_bounded(doc: object) -> bool:
    """Whether the locators `_hook_entries` would build for doc stay under
    MAX_HOOK_LOCATOR_CHARS: each prompt's locator holds its whole event key."""
    if not isinstance(doc, dict) or not isinstance(doc.get("hooks"), dict):
        return True  # _hook_entries rejects it without building a locator
    total = 0
    for event, groups in doc["hooks"].items():
        if len(str(event)) > MAX_HOOK_EVENT_CHARS:
            return False  # _bounded_events drops these first
        if not isinstance(groups, list):
            continue
        count = sum(
            len(g["hooks"])
            for g in groups
            if isinstance(g, dict) and isinstance(g.get("hooks"), list)
        )
        total += len(str(event)) * count
        if total > MAX_HOOK_LOCATOR_CHARS:
            return False
    return True


def _marker(root: Root, rel: PurePosixPath) -> bool:
    try:
        return root.probe(rel)
    except (Skip, OSError):
        # The walker cannot tell whether this marker is present, so not which layout
        # this is.
        raise CandidateError("no-layout") from None


def _layout(root: Root) -> tuple[str, bool]:
    """The layout and whether a marketplace marker is present; CandidateError if none or
    more than one layout is marked, or a marker cannot be examined."""
    found = [layout for layout, marker in _MARKERS.items() if _marker(root, marker)]
    marketplace = _marker(root, _MARKETPLACE)
    if not found:
        raise CandidateError("no-layout")
    if len(found) > 1:
        raise CandidateError("ambiguous-layout")
    return found[0], marketplace


def enumerate_candidate(root: Root, candidate_id: str) -> Enumeration:
    try:
        listing = root.listdir(_DOT)
    except (Skip, OSError):
        raise CandidateError("no-layout") from None
    top = dict(listing)
    layout, marketplace = _layout(root)
    walk = _Walker(root, candidate_id)
    if marketplace:
        walk.skipped["unsupported-declaration"] += 1
    try:
        if layout == "skill":
            walk.item("skill", "entry", root.name, PurePosixPath("SKILL.md"))
            walk.markdown(
                _DOT, "skill", "supporting", listing, frozenset({"SKILL.md", ".mcp.json"})
            )
            walk.mcp(top)
        else:
            walk.other_files += sum(_unread_top(layout, n, t) for n, t in top.items())
            walk.manifest(_MARKERS[layout])
            walk.odd(top, ".mcp.json")  # in a skill, the walk of the root counts it
            walk.mcp(top)
            walk.skills(top)
            if layout == "claude-plugin":
                for folder, kind in (("commands", "command"), ("agents", "agent")):
                    typ = top.get(folder)
                    if typ in ("link", "special"):
                        walk.skipped[typ] += 1
                    elif typ == "dir":
                        walk.components(folder, kind)
                walk.hooks(top)
                for name in ("CLAUDE.md", "AGENTS.md"):
                    typ = top.get(name)
                    if typ == "file":
                        walk.item("instruction_file", "entry", name, PurePosixPath(name))
                    elif typ in ("link", "special"):
                        walk.skipped[typ] += 1
    except Skip as e:
        if e.reason != "budget":
            raise
        walk.skipped["budget"] += 1
    return Enumeration(
        layout=layout,
        items=tuple(walk.items),
        skipped=dict(walk.skipped),
        command_hooks_present=walk.command_hooks,
        mcp_servers=walk.mcp_servers,
        other_files=walk.other_files,
    )


def item_fields(item: Item, data: bytes) -> list[Field]:
    if item.role == "supporting" or item.kind == "instruction_file":
        text = data.decode("utf-8", errors="replace")
        return [Field(item.source_id, "skill", "body", text, 0)] if text else []
    if item.kind == "hook_prompt":
        # Enumerated for its prompts; if it now has none, or is too big to parse
        # safely, it was not assessed.
        doc, _ = _bounded_events(_json(data))
        prompts = _hook_entries(doc)[0] if _hooks_bounded(doc) else None
        if not prompts:
            raise Skip("malformed")
        sid = item.source_id
        return [Field(sid, "hook_prompt", loc, p, i) for i, (loc, p) in enumerate(prompts)]
    return fields_from_bytes(item.source_id, item.kind, data)


def read_item(root: Root, item: Item) -> tuple[list[Field], str]:
    data = root.read(item.rel)
    return item_fields(item, data), hashlib.sha256(data).hexdigest()
