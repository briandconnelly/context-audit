"""Inventory of third-party content a coding agent installation holds on disk.

Nothing is started and no command is run: skills, plugin files, and MCP server
configuration are enumerated from disk, and the readable parts become `Field`s.
Every file is opened relative to a directory handle on its trusted root, one path
component at a time with O_NOFOLLOW, and checked as a regular file on the open handle.
MCP server entries contribute only a name, a transport, and an executable base name or
a URL's scheme and host; arguments, environment values, headers, and URL paths are
never copied into a `Source` or a `Field`.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from context_audit.text import Field

MAX_SOURCES = 2_000
MAX_FILES = 5_000
MAX_DIR_ENTRIES = 10_000  # per directory, counted before any filtering
DEFAULT_MAX_BYTES = 1_000_000

SKIP_REASONS = frozenset(
    {
        "symlink-escape",
        "not-regular",
        "too-large",
        "malformed",
        "outside-root",
        "too-many",
        "code-not-scanned",  # pi extensions: executable code, listed and counted, never read
    }
)

_BODY_SURFACE = {"skill": "skill", "command": "command", "agent": "agent"}
_KEY = re.compile(r"^([A-Za-z0-9_-]+):[ \t]*(.*?)[ \t]*$")
_BLOCK = re.compile(r"^([|>])([+-]?)\d?$")


@dataclass(frozen=True)
class Source:
    source_id: str
    # "skill" | "command" | "agent" | "hook_prompt" | "instruction_file" | "plugin_file"
    # | "mcp_server" | "extension"
    kind: str
    name: str  # as found on disk; third-party text
    path: Path | None
    label: str  # "discovered" | "configured"
    skipped: str  # "" or a member of SKIP_REASONS
    transport: str = ""  # mcp_server only: "stdio" | "http" | "sse"
    endpoint: str = ""  # mcp_server only: executable base name, or URL scheme and host
    # trusted top root (claude_dir, project, claude_json's parent, or for an instruction
    # file the directory it was found in)
    root: Path | None = None


@dataclass(frozen=True)
class Roots:
    claude_dir: Path
    claude_json: Path
    project: Path | None
    codex_dir: Path | None = None
    pi_dir: Path | None = None


def default_roots(project: Path | None) -> Roots:
    home = Path.home()
    return Roots(home / ".claude", home / ".claude.json", project)


def _source_id(*parts: str) -> str:
    return (
        "src-" + hashlib.sha256("\0".join(parts).encode("utf-8", "surrogatepass")).hexdigest()[:8]
    )


class _Full(Exception):
    pass


class _Absent(Exception):
    pass


def _open_component(name: str, flags: int, dir_fd: int) -> int:
    """Open one path component without following a symlink; raise _Skip with the reason."""
    try:
        return os.open(name, flags | os.O_NOFOLLOW, dir_fd=dir_fd)
    except FileNotFoundError:
        raise _Absent from None
    except OSError:
        try:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            raise _Absent from None
        except OSError:
            raise _Skip("not-regular") from None
        raise _Skip("symlink-escape" if stat.S_ISLNK(info.st_mode) else "not-regular") from None


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _open_dir(root: Path, rel: Path) -> int:
    """A directory handle on root/rel, walked from root one component at a time."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    for part in rel.parts:
        try:
            nxt = _open_component(part, os.O_RDONLY | os.O_DIRECTORY, fd)
        finally:
            os.close(fd)
        fd = nxt
    return fd


def _read(root: Path, rel: Path, max_bytes: int) -> tuple[bytes, str]:
    """Read root/rel without following any symlink below root.

    Returns (data, "") or (b"", skip reason); raises _Absent if the file does not exist.
    """
    try:
        parent = _open_dir(root, rel.parent)
    except _Skip as e:
        return b"", e.reason
    except FileNotFoundError:
        raise _Absent from None
    try:
        fd = _open_component(rel.name, os.O_RDONLY | os.O_NONBLOCK, parent)
    except _Skip as e:
        return b"", e.reason
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return b"", "not-regular"
        if info.st_size > max_bytes:
            return b"", "too-large"
        chunks, remaining = [], max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 16))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            return b"", "too-large"
        return data, ""
    finally:
        os.close(fd)


def _json(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):  # RecursionError: nesting deeper than the decoder allows
        return None


class _Walk:
    """Enumeration state. Every path is relative to a trusted top root."""

    def __init__(self) -> None:
        self.sources: list[Source] = []
        self.files = 0
        self.listed: set[tuple[int, int]] = set()  # (device, inode) of instruction files

    def add(self, source: Source) -> None:
        if len(self.sources) >= MAX_SOURCES:
            raise _Full
        self.sources.append(source)

    def skip(self, kind: str, name: str, path: Path | None, reason: str, *extra: str) -> None:
        sid = _source_id(kind, str(path), reason, *extra)
        self.add(Source(sid, kind, name, path, "discovered", reason))

    def read(self, root: Path, rel: Path) -> tuple[bytes, str]:
        """Read a file for enumeration; raises _Absent when it does not exist."""
        self.spend()
        return _read(root, rel, DEFAULT_MAX_BYTES)

    def spend(self) -> None:
        """Count one file read, or one directory listed by a walk that can recurse,
        against MAX_FILES; raises _Full once it is spent."""
        self.files += 1
        if self.files > MAX_FILES:
            raise _Full

    def file(self, kind: str, name: str, root: Path, rel: Path) -> None:
        try:
            _, skipped = self.read(root, rel)
        except _Absent:
            return
        path = root / rel
        sid = _source_id(kind, str(path))
        self.add(Source(sid, kind, name, path, "discovered", skipped, root=root))

    def entries(self, root: Path, rel: Path, kind: str = "plugin_file") -> list[os.DirEntry[str]]:
        """Entries of root/rel, listed from a handle walked without following symlinks.

        A container reached through a symlink is recorded as skipped, as `kind`. So is one
        that cannot be listed ("not-regular", as for a file that cannot be opened) or that
        holds more than MAX_DIR_ENTRIES entries ("too-many"); none of its entries are used.
        """
        try:
            fd = _open_dir(root, rel)
        except (_Absent, FileNotFoundError):
            return []
        except _Skip as e:
            self.skip(kind, str(rel), root / rel, e.reason)
            return []
        try:
            with os.scandir(fd) as it:
                listed = list(itertools.islice(it, MAX_DIR_ENTRIES + 1))
        except OSError:
            self.skip(kind, str(rel), root / rel, "not-regular")
            return []
        finally:
            os.close(fd)
        if len(listed) > MAX_DIR_ENTRIES:
            self.skip(kind, str(rel), root / rel, "too-many")
            return []
        return sorted(listed, key=lambda e: e.name)

    def subdirs(self, root: Path, rel: Path, kind: str) -> list[tuple[str, Path]]:
        """(name, path relative to root) of each subdirectory. A symlinked one is followed
        only when its target is a directory inside root, and then read by the target's
        path, still one component at a time without following symlinks; otherwise it is
        recorded as skipped, as `kind`."""
        found = []
        for entry in self.entries(root, rel, kind):
            if entry.is_symlink():
                target = _inside(root, root / rel / entry.name)
                if target is None:
                    self.skip(kind, entry.name, root / rel / entry.name, "symlink-escape")
                else:
                    found.append((entry.name, target))
            elif entry.is_dir(follow_symlinks=False):
                found.append((entry.name, rel / entry.name))
        return found


def _inside(root: Path, link: Path, bound: Path = Path()) -> Path | None:
    """The directory `link` resolves to, relative to root, or None when it is not a
    directory strictly inside root. With `bound` (a package's own directory, relative to
    root) it must instead be root/bound or a directory inside it."""
    try:
        real, base = link.resolve(strict=True), root.resolve(strict=True)
        top = (base / bound).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None
    if not real.is_dir() or real == base or not real.is_relative_to(top):
        return None
    return real.relative_to(base)


def _skills(walk: _Walk, root: Path, rel: Path) -> None:
    seen: set[Path] = set()
    for name, path in walk.subdirs(root, rel, "skill"):
        if path not in seen:
            seen.add(path)
            walk.file("skill", name, root, path / "SKILL.md")


def _components(walk: _Walk, root: Path, base: Path) -> None:
    """Commands and agents: the top-level .md files of base/commands and base/agents."""
    for kind, folder in (("command", "commands"), ("agent", "agents")):
        for entry in walk.entries(root, base / folder, kind):
            if entry.name.endswith(".md"):
                walk.file(kind, entry.name.removesuffix(".md"), root, base / folder / entry.name)


# --- instruction files -------------------------------------------------------------------
#
# The files a host loads into the model's context from the project and the directories
# above it. Each directory searched is a trusted root, and each candidate a fixed relative
# path below it, read like every other source. Where a host takes only the first name that
# exists, or chooses by a setting, every name present is listed: over-coverage is the safe
# direction for an audit. Nothing inside the host's own config directory is listed; that
# is the owner's text.

RULES_MAX_DEPTH = 8  # directory levels below .claude/rules; deeper is "too-many"
# Claude Code reads AGENTS.md from 2.1.277, by default only when no CLAUDE.md applies.
_CLAUDE_INSTRUCTIONS = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    ".claude/CLAUDE.md",
    "AGENTS.md",
    ".claude/AGENTS.md",
)
_CODEX_INSTRUCTIONS = ("AGENTS.override.md", "AGENTS.md")  # codex-rs core/src/agents_md.rs
# pi 1.7.0 dist/core/resource-loader.js: loadContextFileFromDir, and SYSTEM.md lookup.
_PI_INSTRUCTIONS = ("AGENTS.override.md", "AGENTS.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD")
_PI_PROJECT_INSTRUCTIONS = (".pi/SYSTEM.md", ".pi/APPEND_SYSTEM.md")


def _chain(project: Path) -> list[Path]:
    """The project and every directory above it, nearest first. The path is resolved as
    the filesystem resolves it, so `link/..` is the parent of the link's target, where a
    host's working directory would be."""
    project = Path(os.path.realpath(project))
    return [project, *project.parents]


def _git_chain(project: Path) -> list[Path]:
    """`_chain`, ending at the nearest directory that holds .git (a directory, or the
    file a worktree or submodule has); the project alone when there is none. The entry is
    not followed: a .git of any kind marks the root."""
    chain = _chain(project)
    for i, d in enumerate(chain):
        if os.path.lexists(d / ".git"):
            return chain[: i + 1]
    return chain[:1]


def _within(path: Path, config: Path) -> bool:
    """Whether path is config or lies inside it, as written or once the symlinks in the
    path's directory and in config are resolved."""
    plain = (os.path.abspath(path), os.path.abspath(config))
    real = (
        os.path.join(os.path.realpath(path.parent), path.name),
        os.path.realpath(config),
    )
    return any(p == c or p.startswith(c.rstrip(os.sep) + os.sep) for p, c in (plain, real))


def _entry_key(root: Path, rel: Path) -> tuple[int, int] | None:
    """(device, inode) of root/rel when it is a regular file reached without following a
    symlink below root, else None. The root itself failing to open raises OSError."""
    try:
        parent = _open_dir(root, rel.parent)
    except (_Absent, _Skip, FileNotFoundError):
        return None
    try:
        info = os.stat(rel.name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        return None
    finally:
        os.close(parent)
    return (info.st_dev, info.st_ino) if stat.S_ISREG(info.st_mode) else None


def _instruction_file(walk: _Walk, root: Path, rel: Path, config: Path) -> None:
    """List root/rel unless it is in the config directory or is a file already listed
    under another name (a case-insensitive volume, or a hard link)."""
    if _within(root / rel, config):
        return
    key = _entry_key(root, rel)
    if key is not None:
        if key in walk.listed:
            return
        walk.listed.add(key)
    walk.file("instruction_file", rel.name, root, rel)


def _instruction_files(walk: _Walk, dirs: list[Path], names: tuple[str, ...], config: Path) -> None:
    for d in dirs:
        try:
            for name in names:
                _instruction_file(walk, d, Path(name), config)
        except OSError:
            # The directory cannot be opened (search-only, say), so what it holds is
            # unknown, though a host may still read a file in it by name: one skip for it.
            if not _within(d, config):
                walk.skip("instruction_file", "", d, "not-regular")


def _links_to_dir(entry: os.DirEntry[str]) -> bool:
    """Whether a symlink is to a directory, or to something that cannot be examined."""
    try:
        return entry.is_dir()
    except OSError:
        return True


def _rules(walk: _Walk, root: Path, rel: Path, config: Path, depth: int = 0) -> None:
    """Every .md file below root/rel (a project's .claude/rules), as Claude Code finds
    them. A symlinked directory is recorded as skipped, not followed."""
    walk.spend()  # a tree of nothing but directories must still run out of budget
    for entry in walk.entries(root, rel, "instruction_file"):
        below = rel / entry.name
        if entry.is_dir(follow_symlinks=False):
            if depth >= RULES_MAX_DEPTH:
                walk.skip("instruction_file", entry.name, root / below, "too-many")
            else:
                _rules(walk, root, below, config, depth + 1)
        elif entry.is_symlink() and _links_to_dir(entry):
            walk.skip("instruction_file", entry.name, root / below, "symlink-escape")
        elif entry.name.endswith(".md"):
            _instruction_file(walk, root, below, config)


def _endpoint(server: dict) -> tuple[str, str]:
    kind = server.get("type")
    url = server.get("url")
    if isinstance(url, str) and kind != "stdio":
        transport = "sse" if kind == "sse" else "http"
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
            port = parts.port
        except ValueError:
            return transport, ""
        if not parts.scheme or not host:
            return transport, ""
        return transport, f"{parts.scheme}://{host}" + (f":{port}" if port else "")
    command = server.get("command")
    if isinstance(command, str):
        tokens = command.split()
        return "stdio", os.path.basename(tokens[0]) if tokens else ""
    return "", ""


def _servers(walk: _Walk, servers: object, scope: str, path: Path) -> bool:
    if servers is None:
        return True
    if not isinstance(servers, dict):
        return False
    for name, server in servers.items():
        sid = _source_id("mcp_server", scope, str(name))
        if not isinstance(server, dict):
            walk.add(Source(sid, "mcp_server", str(name), path, "configured", "malformed"))
            continue
        transport, endpoint = _endpoint(server)
        walk.add(Source(sid, "mcp_server", str(name), path, "configured", "", transport, endpoint))
    return True


def _mcp_file(walk: _Walk, root: Path, rel: Path, scope: str, projects: bool = False) -> None:
    try:
        data, skipped = walk.read(root, rel)
    except _Absent:
        return
    path = root / rel
    doc = _json(data) if not skipped else None
    ok = isinstance(doc, dict) and _servers(walk, doc.get("mcpServers"), scope, path)
    if ok and projects and isinstance(doc, dict):
        entries = doc.get("projects")
        if isinstance(entries, dict):
            for proj, conf in entries.items():
                if isinstance(conf, dict):
                    ok = _servers(walk, conf.get("mcpServers"), f"local:{proj}", path) and ok
        elif entries is not None:
            ok = False
    if skipped or not ok:
        sid = _source_id("mcp_server", str(path))
        walk.add(Source(sid, "mcp_server", "", path, "configured", skipped or "malformed"))


MAX_HOOK_LOCATOR_CHARS = 1_000_000  # event-key characters x hooks, before hooks are parsed
MAX_HOOK_EVENT_CHARS = 200  # a longer event key is part of every locator of its prompts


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


def _hook_entries(doc: object) -> tuple[list[tuple[str, str]] | None, bool]:
    """(locator, prompt) pairs and whether any command hook exists; None when wrong-shaped."""
    if not isinstance(doc, dict) or not isinstance(doc.get("hooks"), dict):
        return None, False
    prompts: list[tuple[str, str]] = []
    commands = False
    for event, groups in doc["hooks"].items():
        if not isinstance(groups, list):
            return None, False
        for i, group in enumerate(groups):
            hooks = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(hooks, list):
                return None, False
            for j, hook in enumerate(hooks):
                if not isinstance(hook, dict):
                    return None, False
                if hook.get("type") == "prompt":
                    if not isinstance(hook.get("prompt"), str):
                        return None, False
                    prompts.append((f"hooks.{event}[{i}].hooks[{j}].prompt", hook["prompt"]))
                elif hook.get("type") == "command":
                    commands = True
    return prompts, commands


def _hooks(walk: _Walk, root: Path, prel: Path, name: str) -> None:
    rel = prel / "hooks" / "hooks.json"
    try:
        data, skipped = walk.read(root, rel)
    except _Absent:
        return
    path = root / rel
    doc, dropped = _bounded_events(_json(data)) if not skipped else (None, 0)
    if dropped:
        walk.skip("hook_prompt", name, path, "malformed", "event")
    if not skipped and not _hooks_bounded(doc):
        skipped = "malformed"
    prompts, commands = _hook_entries(doc) if not skipped else (None, False)
    if prompts is None:
        walk.skip("hook_prompt", name, path, skipped or "malformed")
        return
    if prompts:
        sid = _source_id("hook_prompt", str(path))
        walk.add(Source(sid, "hook_prompt", name, path, "discovered", "", root=root))
    if commands:
        sid = _source_id("plugin_file", str(path))
        walk.add(Source(sid, "plugin_file", name, path, "discovered", ""))


def _plugin(walk: _Walk, key: str, root: Path, prel: Path) -> None:
    walk.file("plugin_file", key, root, prel / ".claude-plugin" / "plugin.json")
    _skills(walk, root, prel / "skills")
    _components(walk, root, prel)
    _hooks(walk, root, prel, key)
    _mcp_file(walk, root, prel / ".mcp.json", f"plugin:{key}")
    for fname in ("CLAUDE.md", "AGENTS.md"):
        walk.file("skill", f"{key}/{fname}", root, prel / fname)


def _plugin_rel(install: str, claude_dir: Path) -> Path | None:
    """installPath relative to claude_dir, or None when it is not absolute or lies outside.

    The relative path is only ever opened by walking from claude_dir with O_NOFOLLOW,
    so a symlink swapped in later is refused rather than followed.
    """
    path = Path(install)
    if not path.is_absolute():
        return None
    real, top = path.resolve(), claude_dir.resolve()  # ValueError on a NUL: the caller skips
    if not real.is_relative_to(top) or real == top:
        return None
    return real.relative_to(top)


def _plugins(walk: _Walk, claude_dir: Path) -> None:
    rel = Path("plugins", "installed_plugins.json")
    try:
        data, skipped = walk.read(claude_dir, rel)
    except _Absent:
        return
    path = claude_dir / rel
    doc = _json(data) if not skipped else None
    plugins = doc.get("plugins") if isinstance(doc, dict) else None
    if not isinstance(plugins, dict):
        walk.skip("plugin_file", "", path, skipped or "malformed")
        return
    for key, entries in plugins.items():
        key = str(key)
        for index, entry in enumerate(entries if isinstance(entries, list) else [entries]):
            install = entry.get("installPath") if isinstance(entry, dict) else None
            if not isinstance(install, str) or not install:
                walk.skip("plugin_file", key, None, "malformed", key, str(index))
                continue
            try:
                prel = _plugin_rel(install, claude_dir)
            except (ValueError, OSError, RuntimeError):
                walk.skip("plugin_file", key, None, "malformed", key, str(index))
                continue
            if prel is None:
                walk.skip("plugin_file", key, None, "outside-root", key, str(index))
                continue
            try:
                os.close(_open_dir(claude_dir, prel))
            except (_Absent, FileNotFoundError):
                continue
            except _Skip as e:
                walk.skip("plugin_file", key, claude_dir / prel, e.reason)
                continue
            _plugin(walk, key, claude_dir, prel)


def _codex_config(walk: _Walk, root: Path, rel: Path, scope: str) -> None:
    try:
        data, skipped = walk.read(root, rel)
    except _Absent:
        return
    path = root / rel
    if not skipped:
        try:
            doc = tomllib.loads(data.decode("utf-8"))
            if _servers(walk, doc.get("mcp_servers"), scope, path):
                return
        except (ValueError, RecursionError):
            pass
    sid = _source_id("mcp_server", str(path))
    walk.add(Source(sid, "mcp_server", "", path, "configured", skipped or "malformed"))


def _codex_sources(walk: _Walk, root: Path, project: Path | None) -> None:
    _skills(walk, Path.home(), Path(".agents", "skills"))
    if root.is_dir():
        _skills(walk, root, Path("skills"))
        _codex_config(walk, root, Path("config.toml"), "codex:user")
        for _, market in walk.subdirs(root, Path("plugins", "cache"), "plugin_file"):
            for name, plugin in walk.subdirs(root, market, "plugin_file"):
                for _, version in walk.subdirs(root, plugin, "plugin_file"):
                    manifest = version / ".codex-plugin" / "plugin.json"
                    walk.file("plugin_file", name, root, manifest)
                    _skills(walk, root, version / "skills")
                    _mcp_file(walk, root, version / ".mcp.json", f"codex:plugin:{version}")
    if project is not None and project.is_dir():
        _skills(walk, project, Path(".agents", "skills"))
        _codex_config(walk, project, Path(".codex", "config.toml"), "codex:project")
        _instruction_files(walk, _git_chain(project), _CODEX_INSTRUCTIONS, root)


# --- pi ----------------------------------------------------------------------------------
#
# Mirrors pi 1.7.0's discovery (docs/skills.md, prompt-templates.md, packages.md,
# settings.md "Resources", mcp.md; dist/core/package-manager.js). The same kinds of source
# as for Claude Code and Codex are listed: skills, commands (pi's prompt templates), MCP
# servers (counted, never started), and packaged resources. Extensions are executable
# TypeScript or JavaScript: they are listed as skipped with "code-not-scanned", never
# read. Themes carry no instructions and are not listed. Instruction files (AGENTS.md,
# SYSTEM.md, ...) are listed from the project and the directories above it, never from
# the agent directory; see "instruction files" above.
#
# Where pi narrows what it loads (ignore files, per-package filters in settings, `!`, `+`
# and `-` entries, globs in a package manifest), this lists more, never less:
# over-coverage is the safe direction for an audit. Project sources are listed whether or
# not pi's project trust would load them, as for Claude Code.
#
# Trusted roots. Every file is still read by walking from a root with O_NOFOLLOW.
# - Conventional locations are read from the root that holds them: the agent dir, the
#   home directory (~/.agents/skills), the project, or a project ancestor.
# - A path named in the owner's own `<pi_dir>/settings.json` (relative to the agent dir,
#   `~`, or absolute) is the owner's choice: it is read from its parent directory, so a
#   symlink at or below the named path is still not followed.
# - A path named in a project's `.pi/settings.json` is less trusted (it arrives with a
#   cloned repository): it must lie inside the project, or it is skipped "outside-root".
# - A path in a package manifest must lie inside the package, or it is skipped
#   "outside-root" (pi itself does not require this). Discovery below a package keeps
#   the package as its boundary: a directory symlink that resolves outside it is
#   skipped "symlink-escape".

PI_MAX_DEPTH = 8  # directory levels below a pi resource root; deeper is "too-many"
_PI_RESOURCES = (("skills", "skill"), ("prompts", "command"), ("extensions", "extension"))
_PI_MANIFEST_FIELDS = ("extensions", "skills", "prompts", "themes")  # pi-manifest.js
_NPM_NAME = re.compile(r"^(@?[^@]+(?:/[^@]+)?)(?:@(.+))?$")  # PackageManager.parseNpmSpec
_NON_LOCAL = ("git:", "github:", "http:", "https:", "ssh:")  # utils/paths.js isLocalPath


def _unique(sources: list[Source]) -> list[Source]:
    """The first source of each ID: pi locations can overlap (a settings entry naming a
    conventional directory), and one file is one source."""
    seen: set[str] = set()
    out = []
    for s in sources:
        if s.source_id not in seen:
            seen.add(s.source_id)
            out.append(s)
    return out


def _probe(root: Path, rel: Path) -> str:
    """What root/rel is, walked without following symlinks: "dir", "file" (anything that
    is not a directory), "absent", or a skip reason."""
    try:
        os.close(_open_dir(root, rel))
    except (_Absent, FileNotFoundError):
        return "absent"
    except _Skip as e:
        return "file" if e.reason == "not-regular" else e.reason
    except (OSError, ValueError):
        return "absent"
    return "dir"


def _pi_children(
    walk: _Walk,
    root: Path,
    rel: Path,
    kind: str,
    listed: list[os.DirEntry[str]] | None = None,
    bound: Path | None = None,
) -> tuple[list[Path], list[str]]:
    """(subdirectories, file names) of root/rel that pi visits: not dot entries and not
    node_modules. A symlinked directory is followed only when it resolves inside root, as
    in `_Walk.subdirs`; one that resolves elsewhere is skipped "symlink-escape". With
    `bound` (a package's own directory) the target must resolve inside root/bound
    instead. A symlinked file is returned as a file name, so reading it records
    "symlink-escape"."""
    dirs: list[Path] = []
    files: list[str] = []
    for entry in walk.entries(root, rel, kind) if listed is None else listed:
        if entry.name.startswith(".") or entry.name == "node_modules":
            continue
        path = root / rel / entry.name
        if entry.is_symlink():
            target = _inside(root, path, bound or Path())
            if target is not None:
                dirs.append(target)
            elif path.is_dir():
                walk.skip(kind, entry.name, path, "symlink-escape")
            elif path.exists():
                files.append(entry.name)
        elif entry.is_dir(follow_symlinks=False):
            dirs.append(rel / entry.name)
        else:
            files.append(entry.name)
    return dirs, files


def _deeper(walk: _Walk, kind: str, root: Path, rel: Path, depth: int) -> bool:
    if depth < PI_MAX_DEPTH:
        return True
    walk.skip(kind, rel.name, root / rel, "too-many")
    return False


def _pi_skill_tree(
    walk: _Walk, root: Path, rel: Path, mode: str, depth: int = 0, bound: Path | None = None
) -> None:
    """Skills under root/rel as pi's collectSkillEntries finds them: a directory holding
    SKILL.md is one skill and is not searched further; other directories are searched
    recursively. A standalone .md file is a skill only directly in a pi skills directory
    (mode "pi"), or only below the top of an Agent Skills directory (mode "agents")."""
    walk.spend()  # a tree of nothing but directories must still run out of budget
    listed = walk.entries(root, rel, "skill")
    marker = next((e for e in listed if e.name == "SKILL.md"), None)
    if marker is not None and not marker.is_dir(follow_symlinks=False):
        # Recorded either way (a symlink or non-regular file as skipped), but only a
        # regular file is pi's skill marker; otherwise the directory is searched on.
        walk.file("skill", rel.name or root.name, root, rel / "SKILL.md")
        if marker.is_file(follow_symlinks=False):
            return
        listed = [e for e in listed if e is not marker]
    dirs, files = _pi_children(walk, root, rel, "skill", listed, bound)
    if (mode == "pi") == (depth == 0):
        for name in files:
            if name.endswith(".md"):
                walk.file("skill", name.removesuffix(".md"), root, rel / name)
    for sub in dirs:
        if _deeper(walk, "skill", root, sub, depth):
            _pi_skill_tree(walk, root, sub, mode, depth + 1, bound)


def _pi_prompts(
    walk: _Walk, root: Path, rel: Path, recursive: bool, depth: int = 0, bound: Path | None = None
) -> None:
    """Prompt templates (commands): the .md files of root/rel. A conventional prompts
    directory loads direct children only (prompt-templates.md); a directory named in
    settings or a package is searched recursively (collectFiles in package-manager.js)."""
    walk.spend()  # a tree of nothing but directories must still run out of budget
    dirs, files = _pi_children(walk, root, rel, "command", bound=bound)
    for name in files:
        if name.endswith(".md"):
            walk.file("command", name.removesuffix(".md"), root, rel / name)
    if recursive:
        for sub in dirs:
            if _deeper(walk, "command", root, sub, depth):
                _pi_prompts(walk, root, sub, True, depth + 1, bound)


def _pi_extension(walk: _Walk, name: str, root: Path, rel: Path) -> None:
    """Record executable extension code as listed but not scanned."""
    what = _probe(root, rel)
    if what == "absent":
        return
    reason = "code-not-scanned" if what in ("file", "dir") else what
    walk.skip("extension", name, root / rel, reason)


def _inside_rel(base: Path, entry: str) -> Path | None:
    """base/entry normalized, or None when it leaves base (both relative to one root)."""
    if "\0" in entry or os.path.isabs(entry):
        return None
    full = Path(os.path.normpath(base / entry))
    if full.parts[:1] == ("..",) or (base.parts and not full.is_relative_to(base)):
        return None
    return full


def _pi_entry_points(walk: _Walk, root: Path, rel: Path) -> bool:
    """Record a directory's own extension entry points as resolveExtensionEntries finds
    them: package.json `pi.extensions`, else index.ts or index.js. False when none."""
    try:
        data, skipped = walk.read(root, rel / "package.json")
    except _Absent:
        data, skipped = b"", "absent"
    doc = _json(data) if not skipped else None
    pi = doc.get("pi") if isinstance(doc, dict) else None
    listed = pi.get("extensions") if isinstance(pi, dict) else None
    found = False
    if isinstance(listed, list) and all(isinstance(x, str) for x in listed):
        for entry in listed:
            target = _inside_rel(rel, entry)
            if target is None:
                walk.skip("extension", rel.name, None, "outside-root", str(root / rel), entry)
                found = True
            elif _probe(root, target) != "absent":
                _pi_extension(walk, target.name, root, target)
                found = True
    if found:
        return True
    for index in ("index.ts", "index.js"):
        if _probe(root, rel / index) != "absent":
            _pi_extension(walk, rel.name or root.name, root, rel / index)
            return True
    return False


def _pi_extensions(
    walk: _Walk,
    root: Path,
    rel: Path,
    everything: bool = False,
    depth: int = 0,
    bound: Path | None = None,
) -> None:
    """Extensions in root/rel as collectAutoExtensionEntries finds them: the directory's
    own entry points, else its .ts and .js files and each subdirectory's entry points.
    With `everything` (the directory of a manifest glob), every .ts and .js file below."""
    walk.spend()  # a tree of nothing but directories must still run out of budget
    if not everything and _pi_entry_points(walk, root, rel):
        return
    dirs, files = _pi_children(walk, root, rel, "extension", bound=bound)
    for name in files:
        if name.endswith((".ts", ".js")):
            _pi_extension(walk, name, root, rel / name)
    for sub in dirs:
        if not everything:
            _pi_entry_points(walk, root, sub)
        elif _deeper(walk, "extension", root, sub, depth):
            _pi_extensions(walk, root, sub, True, depth + 1, bound)


def _pi_resource(
    walk: _Walk,
    field: str,
    root: Path,
    rel: Path,
    everything: bool = False,
    bound: Path | None = None,
) -> None:
    """A skills, prompts or extensions path from settings or a package: a file is one
    resource (collectFilesFromPaths), a directory is searched as collectResourceFiles
    does. `bound` is the package's own directory when the path came from a package."""
    kind = dict(_PI_RESOURCES)[field]
    what = _probe(root, rel)
    if what == "absent":
        return
    if what not in ("dir", "file"):
        walk.skip(kind, rel.name, root / rel, what)
    elif field == "extensions":
        if what == "file":
            _pi_extension(walk, rel.name, root, rel)
        else:
            _pi_extensions(walk, root, rel, everything, bound=bound)
    elif what == "dir":
        if field == "skills":
            _pi_skill_tree(walk, root, rel, "pi", bound=bound)
        else:
            _pi_prompts(walk, root, rel, recursive=True, bound=bound)
    else:
        name = rel.parent.name if rel.name == "SKILL.md" else rel.name.removesuffix(".md")
        walk.file(kind, name, root, rel)


def _static_prefix(entry: str) -> str:
    """The directories of a glob before its first wildcard ("./res/*.md" is "./res")."""
    parts = entry.split("/")
    for i, part in enumerate(parts):
        if any(c in part for c in "*?["):
            return "/".join(parts[:i]) or "."
    return entry


def _pi_package(walk: _Walk, root: Path, prel: Path, local: bool) -> None:
    """A package's resources: its package.json `pi` manifest when that lists any, else
    the conventional skills/, prompts/ and extensions/ (collectPackageResources). Filters
    on the settings entry are ignored: everything the package declares is listed. A local
    directory with no resources at all is loaded by pi as an extension
    (resolveLocalExtensionSource)."""
    name = prel.name or root.name
    manifest: dict[str, list[str]] = {}
    try:
        data, skipped = walk.read(root, prel / "package.json")
    except _Absent:
        pass
    else:
        path = root / prel / "package.json"
        doc = _json(data) if not skipped else None
        if not isinstance(doc, dict):
            walk.skip("plugin_file", name, path, skipped or "malformed")
        else:
            sid = _source_id("plugin_file", str(path))
            walk.add(Source(sid, "plugin_file", name, path, "discovered", ""))
            pi = doc.get("pi")
            if isinstance(pi, dict):
                for field in _PI_MANIFEST_FIELDS:
                    value = pi.get(field)
                    if isinstance(value, list) and all(isinstance(x, str) for x in value):
                        manifest[field] = value
    found = bool(manifest)
    for field, kind in _PI_RESOURCES:
        if not manifest:
            found = _probe(root, prel / field) != "absent" or found
            _pi_resource(walk, field, root, prel / field, bound=prel)
            continue
        for entry in manifest.get(field, []):
            if entry.startswith(("!", "+", "-")):
                continue  # exclusions and overrides only narrow what other entries name
            glob = any(c in entry for c in "*?[")
            target = _inside_rel(prel, _static_prefix(entry) if glob else entry)
            if target is None:
                walk.skip(kind, name, None, "outside-root", str(root / prel), entry)
            else:
                _pi_resource(walk, field, root, target, everything=glob, bound=prel)
    if local and not found:
        _pi_extension(walk, name, root, prel)


def _pi_git(source: str) -> tuple[str, str] | None:
    """(host, path) of a git package source in the common forms utils/git.js parseGitUrl
    accepts (git:host/path[@ref], git:git@host:path, https://, ssh://, git://), or None
    when it is not a git source. hosted-git-info's other shorthands are not mirrored."""
    text = source.strip()
    # "git:" wraps a source; "git://host/path" is itself a URL and keeps its scheme.
    prefixed = text.startswith("git:") and not text.startswith("git://")
    url = text[4:].strip() if prefixed else text
    if not prefixed and not re.match(r"(?i)^(https?|ssh|git)://", url):
        return None
    scp = re.match(r"^git@([^:/]+):(.+)$", url)
    if scp:
        host, path = scp.group(1), scp.group(2)
    elif "://" in url:
        try:
            parts = urlsplit(url)
            host, path = parts.hostname or "", parts.path
        except ValueError:
            return "", ""
    else:
        host, _, path = url.partition("/")
    path = path.split("#", 1)[0].lstrip("/").split("@", 1)[0].removesuffix(".git").strip("/")
    return host, path


def _safe_parts(value: str, slash: bool) -> bool:
    """Whether an npm name or a git host or path names a directory below its install root
    (buildGitSource's hasUnsafeGitInstallPart, resolveManagedPath)."""
    if not value or "\0" in value or "\\" in value or value.startswith("/"):
        return False
    if not slash and "/" in value:
        return False
    return not {"..", "."} & set(value.split("/"))


def _pi_path(entry: str, base: Path, project: Path | None) -> tuple[Path, Path] | str:
    """(root, rel) for a path in a settings file whose directory is `base`, or a skip
    reason. `project` is set for a project's settings: the path must stay inside it."""
    if "\0" in entry:
        return "malformed"
    text = entry.strip()
    if text == "~" or text.startswith("~/"):  # utils/paths.js normalizePath
        text = str(Path.home()) + text[1:]
    full = Path(os.path.normpath(os.path.join(base, text)))
    if project is None:
        return (full.parent, Path(full.name)) if full.name else "malformed"
    if not full.is_relative_to(project):
        return "outside-root"
    return project, full.relative_to(project)


def _pi_package_source(
    walk: _Walk, source: str, root: Path, base: Path, project: Path | None
) -> None:
    """One `packages` entry. Installed npm and git packages live in `<dir>/npm/
    node_modules/<name>` and `<dir>/git/<host>/<path>`, where `<dir>` is the agent dir or
    the project's .pi (getManagedNpmInstallPath, getGitInstallRoot). A package that is
    configured but not installed has nothing on disk to list."""
    text = source.strip()
    managed: Path | None = None
    git = _pi_git(text) if text.startswith(_NON_LOCAL) else None
    if text.startswith("builtin:"):
        return
    if text.startswith("npm:"):
        m = _NPM_NAME.match(text[4:].strip())
        name = m.group(1) if m else ""
        if _safe_parts(name, slash=True):
            managed = Path("npm", "node_modules", name)
    elif git is not None:
        host, path = git
        if _safe_parts(host, slash=False) and _safe_parts(path, slash=True) and "/" in path:
            managed = Path("git", host, path)
    else:  # a local path; pi also reads an unparseable remote source as one (parseSource)
        where = _pi_path(text, root / base, project)
        if isinstance(where, str):
            walk.skip("plugin_file", "", None, where, str(root / base), text)
            return
        proot, prel = where
        what = _probe(proot, prel)
        if what == "file":
            _pi_extension(walk, prel.name, proot, prel)
        elif what == "dir":
            _pi_package(walk, proot, prel, local=True)
        elif what != "absent":
            walk.skip("plugin_file", prel.name, proot / prel, what)
        return
    if managed is None:
        walk.skip("plugin_file", "", None, "outside-root", str(root / base), text)
        return
    prel = base / managed
    what = _probe(root, prel)
    if what == "dir":
        _pi_package(walk, root, prel, local=False)
    elif what != "absent":
        walk.skip("plugin_file", prel.name, root / prel, what)


def _pi_settings(walk: _Walk, root: Path, base: Path, project: Path | None) -> None:
    """The `skills`, `prompts`, `extensions` and `packages` of root/base/settings.json.
    Paths resolve from the settings file's directory (settings.md "Resources");
    `project` is set for a project's settings, whose paths must stay inside it."""
    rel = base / "settings.json"
    try:
        data, skipped = walk.read(root, rel)
    except _Absent:
        return
    path = root / rel
    doc = _json(data) if not skipped else None
    if not isinstance(doc, dict):
        walk.skip("plugin_file", "", path, skipped or "malformed")
        return
    for field, kind in _PI_RESOURCES:
        entries = doc.get(field)
        if entries is None:
            continue
        if not isinstance(entries, list):
            walk.skip(kind, "", path, "malformed", field)
            continue
        for i, entry in enumerate(entries):
            if not isinstance(entry, str):
                walk.skip(kind, "", path, "malformed", field, str(i))
                continue
            if entry.startswith(("!", "+", "-", "builtin:")) or any(c in entry for c in "*?"):
                continue  # patterns (isPattern) only narrow what the plain entries name
            where = _pi_path(entry, root / base, project)
            if isinstance(where, str):
                walk.skip(kind, "", path, where, field, str(i))
            else:
                _pi_resource(walk, field, *where)
    packages = doc.get("packages")
    if packages is None:
        return
    if not isinstance(packages, list):
        walk.skip("plugin_file", "", path, "malformed", "packages")
        return
    for i, pkg in enumerate(packages):
        source = pkg.get("source") if isinstance(pkg, dict) else pkg
        if not isinstance(source, str) or not source.strip():
            walk.skip("plugin_file", "", path, "malformed", "packages", str(i))
        else:
            _pi_package_source(walk, source, root, base, project)


def _pi_ancestors(project: Path) -> list[Path]:
    """The project and its ancestors up to the nearest one holding .git, where pi looks
    for .agents/skills (collectAncestorAgentsSkillDirs). With no git root pi walks to the
    filesystem root; this lists only the project then, so that nothing above it (the
    owner's home, /) is read unasked."""
    chain = [project, *project.parents]
    for i, d in enumerate(chain):
        if os.path.lexists(d / ".git"):
            return chain[: i + 1]
    return [project]


def _pi_sources(walk: _Walk, pi_dir: Path, project: Path | None) -> None:
    home = Path.home()
    user_agents = os.path.abspath(home / ".agents" / "skills")
    if home.is_dir():
        _pi_skill_tree(walk, home, Path(".agents", "skills"), "agents")
    if pi_dir.is_dir():
        _pi_skill_tree(walk, pi_dir, Path("skills"), "pi")
        _pi_prompts(walk, pi_dir, Path("prompts"), recursive=False)
        _pi_extensions(walk, pi_dir, Path("extensions"))
        _mcp_file(walk, pi_dir, Path("mcp.json"), "pi:user")
        _pi_settings(walk, pi_dir, Path(), None)
    if project is not None and project.is_dir():
        given, project = project, Path(os.path.abspath(project))
        for d in _pi_ancestors(project):
            if os.path.abspath(d / ".agents" / "skills") != user_agents:
                _pi_skill_tree(walk, d, Path(".agents", "skills"), "agents")
        dot = Path(".pi")
        _pi_skill_tree(walk, project, dot / "skills", "pi")
        _pi_prompts(walk, project, dot / "prompts", recursive=False)
        _pi_extensions(walk, project, dot / "extensions")
        _mcp_file(walk, project, dot / "mcp.json", "pi:project")
        _pi_settings(walk, project, dot, project)
        chain = _chain(given)  # resolved from the path as given, before `..` is folded
        _instruction_files(walk, chain, _PI_INSTRUCTIONS, pi_dir)
        _instruction_files(walk, chain[:1], _PI_PROJECT_INSTRUCTIONS, pi_dir)


def pi_mcp_names(pi_dir: Path, project: Path | None) -> list[str]:
    """Names from the two pi MCP configuration files, for terminal readback."""
    walk = _Walk()
    try:
        _mcp_file(walk, pi_dir, Path("mcp.json"), "pi:user")
        if project is not None:
            _mcp_file(walk, project, Path(".pi", "mcp.json"), "pi:project")
    except _Full:
        pass
    return [source.name for source in walk.sources if source.name]


def enumerate_sources(roots: Roots) -> list[Source]:
    walk = _Walk()
    try:
        if roots.pi_dir is not None:
            _pi_sources(walk, roots.pi_dir, roots.project)
            return _unique(walk.sources)
        if roots.codex_dir is not None:
            _codex_sources(walk, roots.codex_dir, roots.project)
            return walk.sources
        if roots.claude_dir.is_dir():
            _skills(walk, roots.claude_dir, Path("skills"))
            _components(walk, roots.claude_dir, Path())
            _plugins(walk, roots.claude_dir)
        _mcp_file(
            walk, roots.claude_json.parent, Path(roots.claude_json.name), "user", projects=True
        )
        if roots.project is not None and roots.project.is_dir():
            _skills(walk, roots.project, Path(".claude", "skills"))
            _components(walk, roots.project, Path(".claude"))
            _mcp_file(walk, roots.project, Path(".mcp.json"), "project")
            config = roots.claude_dir
            _instruction_files(walk, _chain(roots.project), _CLAUDE_INSTRUCTIONS, config)
            if not _within(roots.project / ".claude" / "rules", config):
                _rules(walk, roots.project, Path(".claude", "rules"), config)
    except _Full:
        sid = _source_id("plugin_file", "too-many")
        walk.sources.append(Source(sid, "plugin_file", "", None, "discovered", "too-many"))
    return _unique(walk.sources) if roots.pi_dir is not None else walk.sources


def _fold(lines: list[str]) -> str:
    """Fold lines as YAML does: single newlines become spaces, blank lines newlines."""
    text, prev_blank = "", True
    for line in lines:
        if not line.strip():
            text += "\n"
            prev_blank = True
        else:
            text += ("" if prev_blank else " ") + line
            prev_blank = False
    return text


def _block_scalar(lines: list[str], style: str, chomp: str) -> str:
    while lines and not lines[-1].strip():
        lines.pop()
    indents = [len(x) - len(x.lstrip()) for x in lines if x.strip()]
    cut = min(indents) if indents else 0
    lines = [x[cut:] for x in lines]
    text = "\n".join(lines) if style == "|" else _fold(lines)
    return text if chomp == "-" else text + "\n"


def _continuation(header: list[str], start: int) -> int:
    """Index after the indented or blank lines that continue the value begun before start."""
    end = start
    while end < len(header) and (not header[end].strip() or header[end][:1].isspace()):
        end += 1
    while end > start and not header[end - 1].strip():
        end -= 1
    return end


def _description(header: list[str]) -> tuple[str, set[int]]:
    """The description value and the header line indices it consumed."""
    for i, line in enumerate(header):
        m = _KEY.match(line)
        if not m or m.group(1) != "description":
            continue
        value = m.group(2)
        block = _BLOCK.match(value)
        if block:
            end = _continuation(header, i + 1)
            text = _block_scalar(header[i + 1 : end], block.group(1), block.group(2))
            return text, set(range(i, end))
        quote = value[:1]
        if quote in ("'", '"'):
            parts, end = [value[1:]], i + 1
            while not parts[-1].rstrip().endswith(quote) and end < len(header):
                parts.append(header[end].strip())
                end += 1
            parts[-1] = parts[-1].rstrip().removesuffix(quote)
            return _fold(parts), set(range(i, end))
        end = _continuation(header, i + 1)
        parts = [value] + [x.strip() for x in header[i + 1 : end]]
        return _fold(parts).strip(), set(range(i, end))
    return "", set()


def _split_frontmatter(text: str) -> tuple[str, str, str]:
    """(description, unparsed header text, body) of Markdown with optional frontmatter."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n") != "---":
        return "", "", text
    for k in range(1, len(lines)):
        if lines[k].rstrip("\r\n") == "---":
            header = [x.rstrip("\r\n") for x in lines[1:k]]
            description, used = _description(header)
            rest = [x for n, x in enumerate(header) if n not in used and x.strip()]
            return description, "\n".join(rest), "".join(lines[k + 1 :])
    return "", "", text


def read_fields(source: Source, *, max_bytes: int = DEFAULT_MAX_BYTES) -> list[Field]:
    return read_source(source, max_bytes=max_bytes)[0]


def read_source(source: Source, *, max_bytes: int = DEFAULT_MAX_BYTES) -> tuple[list[Field], bool]:
    """The source's fields, and whether it could be read now (False when it vanished,
    changed type, or grew past the limit since enumeration)."""
    if source.skipped or source.root is None or source.path is None:
        return [], False
    if source.kind not in _BODY_SURFACE and source.kind not in ("hook_prompt", "instruction_file"):
        return [], False
    try:
        data, skipped = _read(source.root, source.path.relative_to(source.root), max_bytes)
    except (_Absent, ValueError, OSError):
        return [], False
    if skipped:
        return [], False
    if source.kind == "hook_prompt":
        # Changed since enumeration into something it would have skipped whole: report it
        # unreadable rather than as a clean scan of nothing.
        doc, _ = _bounded_events(_json(data))
        if not _hooks_bounded(doc) or _hook_entries(doc)[0] is None:
            return [], False
    return fields_from_bytes(source.source_id, source.kind, data), True


def fields_from_bytes(source_id: str, kind: str, data: bytes) -> list[Field]:
    """The fields of a file of the given kind ("skill", "command", "agent", "hook_prompt"
    or "instruction_file"), from its bytes."""
    sid = source_id
    if kind == "hook_prompt":
        doc, _ = _bounded_events(_json(data))
        prompts = _hook_entries(doc)[0] if _hooks_bounded(doc) else None
        return [Field(sid, "hook_prompt", loc, p, i) for i, (loc, p) in enumerate(prompts or [])]
    text = data.decode("utf-8", errors="replace")
    if kind == "instruction_file":
        # A host hands the whole file to the model, so it is one field: read as a skill,
        # a leading `---` block would be cut out and its lines scanned apart from the rest.
        return [Field(sid, "skill", "body", text, 0)] if text else []
    description, unparsed, body = _split_frontmatter(text)
    fields: list[Field] = []
    for surface, locator, text in (
        ("frontmatter", "frontmatter.description", description),
        ("frontmatter", "frontmatter.unparsed", unparsed),
        (_BODY_SURFACE[kind], "body", body),
    ):
        if text:
            fields.append(Field(sid, surface, locator, text, len(fields)))
    return fields
