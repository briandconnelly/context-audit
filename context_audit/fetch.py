"""Resolve and download a pinned GitHub archive in the fetch worker."""

from __future__ import annotations

import io
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http.client import HTTPException, HTTPResponse
from typing import BinaryIO, cast
from urllib.parse import quote, urlsplit

from context_audit.target import GITHUB_API, GITHUB_ARCHIVE, SHA, Target


class FetchError(Exception):
    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


@dataclass(frozen=True)
class Endpoints:
    api: str
    archive: str


GITHUB = Endpoints(GITHUB_API, GITHUB_ARCHIVE)
MAX_RESOLVE_BYTES = 1024
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
TIMEOUT_S = 15.0

_LOOPBACK = re.compile(r"http://127\.0\.0\.1:([0-9]{1,5})")
_ARCHIVE_FORMAT = re.compile(r"[a-z.]{1,20}")


def _is_loopback(origin: str) -> bool:
    match = _LOOPBACK.fullmatch(origin)
    return match is not None and 0 < int(match[1]) <= 65535


def build_opener(endpoints: Endpoints) -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    if _is_loopback(endpoints.api) and _is_loopback(endpoints.archive):
        opener.add_handler(urllib.request.HTTPHandler())
    else:
        opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return opener


def _transport[T](operation: Callable[[], T]) -> T:
    try:
        return operation()
    except (OSError, HTTPException) as error:
        reason = error.reason if isinstance(error, urllib.error.URLError) else error
        status = "timeout" if isinstance(reason, TimeoutError) else "transport-failed"
    # Raise outside the handler so the underlying exception is not attached.
    raise FetchError(status)


def _request(
    opener: urllib.request.OpenerDirector, url: str, accept: str, *, api: bool
) -> HTTPResponse:
    headers = {"User-Agent": "context-audit", "Accept": accept}
    if api:
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    request = urllib.request.Request(url, headers=headers)
    response = _transport(lambda: opener.open(request, timeout=TIMEOUT_S))
    if response is None:
        raise FetchError("transport-failed")
    return response


def _require_status(response: HTTPResponse, expected: int) -> None:
    if response.status == expected:
        return
    if response.status in (404, 409, 422):
        raise FetchError("not-found")
    if response.status == 429 or (
        response.status == 403
        and (
            response.headers.get("X-RateLimit-Remaining", "").strip() == "0"
            or "Retry-After" in response.headers
        )
    ):
        raise FetchError("rate-limited")
    raise FetchError("transport-failed")


def _content_length(response: HTTPResponse) -> int | None:
    values = response.headers.get_all("Content-Length", [])
    if not values:
        return None
    try:
        lengths = {int(value) for value in values}
    except ValueError:
        lengths = set()
    if len(lengths) == 1:
        length = lengths.pop()
        if length >= 0:
            return length
    raise FetchError("transport-failed")


def _read_body(response: HTTPResponse, amount: int) -> bytes:
    # Read into fixed-size buffers so the amount stays bounded by our request,
    # including when the server supplies chunked framing.
    buffer = memoryview(bytearray(min(amount, 64 * 1024)))
    chunks: list[bytes] = []
    while amount:
        block = buffer[:amount]
        received = _transport(lambda block=block: response.readinto(block))
        chunks.append(bytes(block[:received]))
        if received < len(block):
            break
        amount -= received
    return b"".join(chunks)


def resolve_commit(target: Target, endpoints: Endpoints = GITHUB) -> str:
    ref = quote(target.ref or "HEAD", safe="/")
    url = f"{endpoints.api}/repos/{target.owner}/{target.repo}/commits/{ref}"
    with _request(build_opener(endpoints), url, "application/vnd.github.sha", api=True) as response:
        _require_status(response, 200)
        length = _content_length(response)
        body = _read_body(response, MAX_RESOLVE_BYTES + 1)
        if len(body) > MAX_RESOLVE_BYTES:
            raise FetchError("too-large")
        if length is not None and len(body) < length:
            raise FetchError("transport-failed")
        commit = body.strip().decode("ascii", errors="replace")
        if not SHA.fullmatch(commit):
            raise FetchError("transport-failed")
        return commit


def _archive_url(location: str, origin: str, target: Target, commit: str) -> str:
    if any(not (" " <= c <= "~") or c in "%\\?#@" for c in location):
        raise FetchError("transport-failed")
    try:
        redirect = urlsplit(location)
        archive = urlsplit(origin)
        same_origin = (redirect.scheme, redirect.hostname, redirect.port) == (
            archive.scheme,
            archive.hostname,
            archive.port,
        )
    except ValueError:
        same_origin = False
    if not same_origin:
        raise FetchError("transport-failed")
    parts = redirect.path.split("/")
    if len(parts) != 5 or parts[0]:
        raise FetchError("transport-failed")
    _, owner, repo, archive_format, revision = parts
    if (
        owner.lower() != target.owner.lower()
        or repo.lower() != target.repo.lower()
        or not _ARCHIVE_FORMAT.fullmatch(archive_format)
        or "tar.gz" not in archive_format
        or revision != commit
    ):
        raise FetchError("transport-failed")
    return f"{origin}/{target.owner}/{target.repo}/{archive_format}/{commit}"


class _Archive(io.BufferedIOBase):
    def __init__(self, response: HTTPResponse) -> None:
        self._response = response
        self._length = _content_length(response)
        self._received = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int | None = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        if size == 0:
            return b""
        remaining = MAX_ARCHIVE_BYTES - self._received + 1
        amount = remaining if size is None or size < 0 else min(size, remaining)
        data = _read_body(self._response, amount)
        self._received += len(data)
        if self._received > MAX_ARCHIVE_BYTES:
            raise FetchError("too-large")
        if len(data) < amount and self._length is not None and self._received < self._length:
            raise FetchError("transport-failed")
        return data

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            super().close()


def open_archive(target: Target, commit: str, endpoints: Endpoints = GITHUB) -> BinaryIO:
    if not SHA.fullmatch(commit):
        raise ValueError("invalid commit")
    opener = build_opener(endpoints)
    url = f"{endpoints.api}/repos/{target.owner}/{target.repo}/tarball/{commit}"
    with _request(opener, url, "application/vnd.github+json", api=True) as response:
        _require_status(response, 302)
        locations = response.headers.get_all("Location", [])
        if len(locations) != 1:
            raise FetchError("transport-failed")
        archive_url = _archive_url(locations[0], endpoints.archive, target, commit)

    response = _request(opener, archive_url, "application/octet-stream", api=False)
    try:
        _require_status(response, 200)
        return cast("BinaryIO", _Archive(response))
    except BaseException:
        response.close()
        raise
