"""Parse and validate a `vet --url` target: a GitHub URL, an optional ref, subpath or plugin.

Pure string checks. This module imports nothing that opens a socket, so the parent
process can validate a target without loading network code; the fetch worker calls
`check_parts` again on what it is handed.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import PurePosixPath

SHA = re.compile(r"^[0-9a-f]{40}$")
GITHUB_API = "https://api.github.com"
GITHUB_ARCHIVE = "https://codeload.github.com"

_SCHEME = "https://"
_HOST = "github.com"
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")  # used with fullmatch
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")  # used with fullmatch
_URL_FORBIDDEN = frozenset("%\\?#@")
_REF_FORBIDDEN = frozenset("~^:?*[\\% ")
_MAX_REF = 255
_MAX_SUBPATH_BYTES = 1024
# The marketplace manifests `--plugin` reads: Claude Code's, then Codex's.
MARKETPLACE_MANIFESTS = (
    PurePosixPath(".claude-plugin/marketplace.json"),
    PurePosixPath(".agents/plugins/marketplace.json"),
)
PLUGIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")  # used with fullmatch


class TargetError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        # "bad-url" | "host-not-allowed" | "bad-ref" | "bad-subpath" | "bad-plugin"
        self.reason = reason


@dataclass(frozen=True)
class Target:
    owner: str
    repo: str
    ref: str | None
    subpath: PurePosixPath | None
    plugin: str | None = None  # a marketplace plugin name, resolved after the fetch


def _is_control(c: str) -> bool:
    return ord(c) < 0x20 or ord(c) == 0x7F


def _check_owner_repo(owner: str, repo: str) -> None:
    if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo) or repo in (".", ".."):
        raise TargetError("bad-url")


def _check_ref(ref: str) -> None:
    if (
        not 1 <= len(ref) <= _MAX_REF
        or not ref.isascii()
        or any(_is_control(c) or c in _REF_FORBIDDEN for c in ref)
        or ".." in ref
        or "//" in ref
        or "@{" in ref
        or ref.startswith(("-", "/"))
        or ref.endswith(("/", ".", ".lock"))
    ):
        raise TargetError("bad-ref")


def _parse_subpath(subpath: str) -> PurePosixPath:
    parts = subpath.split("/")
    if (
        len(subpath.encode("utf-8", "surrogatepass")) > _MAX_SUBPATH_BYTES
        or "\\" in subpath
        or any(unicodedata.category(c) == "Cc" for c in subpath)
        or any(p in ("", ".", "..") for p in parts)
    ):
        raise TargetError("bad-subpath")
    return PurePosixPath(subpath)


def check_parts(owner: str, repo: str, ref: str | None) -> None:
    """Raise TargetError unless owner, repo and ref are ones `parse_target` accepts."""
    _check_owner_repo(owner, repo)
    if ref is not None:
        _check_ref(ref)


def parse_target(
    url: str, ref: str | None, subpath: str | None, plugin: str | None = None
) -> Target:
    if (
        not url.isascii()
        or any(_is_control(c) or c.isspace() or c in _URL_FORBIDDEN for c in url)
        or url[: len(_SCHEME)].lower() != _SCHEME
    ):
        raise TargetError("bad-url")
    host, sep, path = url[len(_SCHEME) :].partition("/")
    if ":" in host or not sep or not host:
        raise TargetError("bad-url")
    if host.lower() != _HOST:
        raise TargetError("host-not-allowed")
    path = path.removesuffix("/")
    path = path.removesuffix(".git")
    segments = path.split("/")
    if len(segments) != 2:
        raise TargetError("bad-url")
    owner, repo = segments
    check_parts(owner, repo, ref)
    if plugin is not None and not PLUGIN_NAME.fullmatch(plugin):
        raise TargetError("bad-plugin")
    parsed = None if subpath is None else _parse_subpath(subpath)
    return Target(owner, repo, ref, parsed, plugin)


def subpath_text(target: Target) -> str:
    """The subpath as text, "" when there is none; the form `stages` takes."""
    return "" if target.subpath is None else target.subpath.as_posix()
