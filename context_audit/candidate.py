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
_MARKERS = {
    "skill": PurePosixPath("SKILL.md"),
    "claude-plugin": PurePosixPath(".claude-plugin/plugin.json"),
    "codex-plugin": PurePosixPath(".codex-plugin/plugin.json"),
}
_MARKETPLACE = PurePosixPath(".claude-plugin/marketplace.json")
_UNSUPPORTED_KEYS = ("commands", "agents", "skills", "hooks", "outputStyles")
_HOOKS = PurePosixPath("hooks/hooks.json")
_DOT = PurePosixPath(".")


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
    spent: bool = False  # set once any limit is hit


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
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            raise CandidateError("not-a-directory") from None
        if subpath is not None:
            try:
                for part in _parts(subpath):
                    try:
                        nxt = _open_at(part, os.O_RDONLY | os.O_DIRECTORY, fd)
                    finally:
                        os.close(fd)
                    fd = nxt
                    self.name = part
            except (Skip, OSError, ValueError):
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
        if self.budget.spent or time.monotonic() > self.budget.deadline:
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
            try:
                while got < ask:
                    chunk = os.read(fd, min(ask - got, 1 << 16))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    got += len(chunk)
            except OSError:
                raise Skip("unreadable") from None
            finally:
                self.budget.bytes -= got
        finally:
            os.close(fd)
        if got > max_bytes:
            raise Skip("too-large")
        if ask < want and got == ask and info.st_size > got:
            self._spend()
        return b"".join(chunks)

    def listdir(self, rel: PurePosixPath) -> list[tuple[str, str]]:
        self._check()
        fd = self._dir(() if rel == _DOT else _parts(rel))
        found: list[tuple[str, str]] = []
        try:
            with os.scandir(fd) as it:
                for entry in it:
                    if self.budget.entries <= 0:
                        self._spend()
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
        return sorted(found)


class _Walker:
    def __init__(self, root: Root, candidate_id: str) -> None:
        self.root = root
        self.candidate_id = candidate_id
        self.items: list[Item] = []
        self.skipped: Counter[str] = Counter()
        self.command_hooks = False
        self.mcp_servers = 0

    def item(self, kind: str, role: str, name: str, rel: PurePosixPath) -> None:
        budget = self.root.budget
        if budget.items <= 0:
            self.root._spend()
        budget.items -= 1
        sid = _source_id(self.candidate_id, kind, rel)
        self.items.append(Item(sid, kind, role, name, rel))

    def listdir(self, rel: PurePosixPath) -> list[tuple[str, str]] | None:
        try:
            return self.root.listdir(rel)
        except FileNotFoundError:
            return None
        except Skip as e:
            if e.reason == "budget":
                raise
            self.skipped[e.reason] += 1
            return None

    def read(self, rel: PurePosixPath) -> bytes | None:
        try:
            return self.root.read(rel)
        except FileNotFoundError:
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
        """Every *.md file below rel, at any depth, as items of `kind` and `role`."""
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
            elif name.endswith(".md") and name not in exclude:
                self.item(kind, role, PurePosixPath(name).stem, below)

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
        data = self.read(_HOOKS)
        if data is None:
            return
        doc = _json(data)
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


def _layout(root: Root, top: dict[str, str]) -> tuple[str, bool]:
    """The layout and whether a marketplace marker is present; CandidateError if none or
    more than one layout is marked."""
    files: set[PurePosixPath] = {PurePosixPath(n) for n, t in top.items() if t == "file"}
    for folder in (".claude-plugin", ".codex-plugin"):
        if top.get(folder) == "dir":
            try:
                listing = root.listdir(PurePosixPath(folder))
            except (Skip, OSError):
                continue
            files |= {PurePosixPath(folder, n) for n, t in listing if t == "file"}
    found = [layout for layout, marker in _MARKERS.items() if marker in files]
    if not found:
        raise CandidateError("no-layout")
    if len(found) > 1:
        raise CandidateError("ambiguous-layout")
    return found[0], _MARKETPLACE in files


def enumerate_candidate(root: Root, candidate_id: str) -> Enumeration:
    try:
        listing = root.listdir(_DOT)
    except (Skip, OSError):
        raise CandidateError("no-layout") from None
    top = dict(listing)
    layout, marketplace = _layout(root, top)
    walk = _Walker(root, candidate_id)
    if marketplace:
        walk.skipped["unsupported-declaration"] += 1
    try:
        if layout == "skill":
            walk.item("skill", "entry", root.name, PurePosixPath("SKILL.md"))
            walk.markdown(_DOT, "skill", "supporting", listing, frozenset({"SKILL.md"}))
            walk.mcp(top)
        else:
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
                        walk.markdown(PurePosixPath(folder), kind, "entry")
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
    )


def item_fields(item: Item, data: bytes) -> list[Field]:
    if item.role == "supporting" or item.kind == "instruction_file":
        text = data.decode("utf-8", errors="replace")
        return [Field(item.source_id, "skill", "body", text, 0)] if text else []
    return fields_from_bytes(item.source_id, item.kind, data)


def read_item(root: Root, item: Item) -> tuple[list[Field], str]:
    data = root.read(item.rel)
    return item_fields(item, data), hashlib.sha256(data).hexdigest()
