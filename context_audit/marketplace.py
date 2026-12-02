"""Select one plugin from the marketplace manifests of a fetched archive.

Only a plugin whose source is a relative path inside the same archive is selected; any
other source would need a fetch of its own, so it is refused. Nothing read here reaches
the report: the result is a subpath or one fixed reason.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath

from .candidate import Root, Skip
from .target import MARKETPLACE_MANIFESTS, TargetError, _parse_subpath

MAX_MANIFEST_BYTES = 1_000_000
# (manifest path, whether a {"source": "local", "path": ...} object is a documented form)
MANIFESTS = tuple(zip(MARKETPLACE_MANIFESTS, (False, True), strict=True))
# Entry fields that declare components a host loads beside (or instead of) plugin.json.
COMPONENT_KEYS = (
    "commands", "agents", "skills", "hooks", "outputStyles", "themes",
    "mcpServers", "lspServers",
)  # fmt: skip


class SelectionError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        # "no-marketplace" | "bad-manifest" | "plugin-not-found" | "plugin-ambiguous"
        # | "plugin-unsupported-source"
        self.reason = reason


class _Bad(Exception):
    pass


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _Bad
    return dict(pairs)


def _relative(path: object) -> PurePosixPath | None:
    """The subpath a "./" path names, None for the root; SelectionError otherwise."""
    if not isinstance(path, str):
        raise SelectionError("bad-manifest")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate from a JSON escape
        raise SelectionError("bad-manifest") from None
    if path in (".", "./"):
        return None
    if not path.startswith("./"):
        # A bare name under metadata.pluginRoot, or anything else: not followed yet.
        raise SelectionError("plugin-unsupported-source")
    try:
        return _parse_subpath(path[2:].removesuffix("/"))
    except TargetError:
        raise SelectionError("bad-manifest") from None


def _source(entry: dict, local_objects: bool) -> PurePosixPath | None:
    source = entry.get("source")
    if isinstance(source, str):
        return _relative(source)
    if isinstance(source, dict):
        if local_objects and source.get("source") == "local":
            return _relative(source.get("path"))
        # github, url, git-subdir, npm, archive, command: each needs another fetch.
        raise SelectionError("plugin-unsupported-source")
    raise SelectionError("bad-manifest")


def _lookup(root: Root, rel: PurePosixPath, name: str) -> tuple[dict, ...] | None:
    """The entries named `name` in one manifest; None when the manifest is absent. A
    directory, link or special file in its place is a bad manifest, not an absent one."""
    try:
        data = root.read(rel, MAX_MANIFEST_BYTES)
    except FileNotFoundError:
        return None
    except (Skip, OSError):
        raise SelectionError("bad-manifest") from None
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, _Bad, RecursionError):
        raise SelectionError("bad-manifest") from None
    plugins = doc.get("plugins") if isinstance(doc, dict) else None
    if not isinstance(plugins, list) or not all(
        isinstance(p, dict) and isinstance(p.get("name"), str) for p in plugins
    ):
        raise SelectionError("bad-manifest")
    names = [p["name"] for p in plugins]
    if len(set(names)) != len(names):
        raise SelectionError("bad-manifest")  # Claude Code rejects duplicate names
    return tuple(p for p in plugins if p["name"] == name)


def select(root: Root, name: str) -> tuple[PurePosixPath | None, int]:
    """The selected plugin's subpath (None for the archive root) and the number of
    component fields its entries declare, which the command does not follow."""
    found: list[tuple[PurePosixPath | None, dict]] = []
    seen = False
    for rel, local in MANIFESTS:
        entries = _lookup(root, rel, name)
        if entries is None:
            continue
        seen = True
        found.extend((_source(e, local), e) for e in entries)
    if not seen:
        raise SelectionError("no-marketplace")
    if not found:
        raise SelectionError("plugin-not-found")
    if len({path for path, _ in found}) != 1:
        raise SelectionError("plugin-ambiguous")
    declared = sum(key in entry for _, entry in found for key in COMPONENT_KEYS)
    return found[0][0], declared
