"""A loopback stand-in for the GitHub API and archive origins."""

from __future__ import annotations

import threading
import time
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TypedDict


class _Reply(TypedDict, total=False):
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    delay: float


class LoopbackGitHub:
    """Overrides are keyed by path or by ``resolve``, ``tarball`` or ``archive``.

    An override's headers replace the route's default headers. Content-Length
    defaults to the body size, and delay applies between the headers and body.
    """

    def __init__(self, commit: str = "a" * 40, archive_bytes: bytes = b"archive") -> None:
        self.commit = commit
        self.archive_bytes = archive_bytes
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.overrides: dict[str, _Reply] = {}

    def __enter__(self) -> LoopbackGitHub:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.requests.append((self.path, dict(self.headers)))
                route, status, headers, body = outer._reply(self.path)
                override = outer.overrides.get(self.path, outer.overrides.get(route, {}))
                body = override.get("body", body)
                headers = override.get("headers", headers)
                self.send_response(override.get("status", status))
                for name, value in headers:
                    self.send_header(name, value)
                if not any(name.lower() == "content-length" for name, _ in headers):
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                time.sleep(override.get("delay", 0))
                with suppress(BrokenPipeError, ConnectionResetError):
                    self.wfile.write(body)

            def log_message(self, format, *args):  # noqa: A002
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.api = self.archive = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def _reply(self, path: str) -> tuple[str, int, list[tuple[str, str]], bytes]:
        parts = path.split("/")
        if parts[1:2] == ["repos"] and parts[4:5] == ["commits"]:
            return "resolve", 200, [], self.commit.encode("ascii")
        if len(parts) == 6 and parts[1] == "repos" and parts[4] == "tarball":
            _, _, owner, repo, _, commit = parts
            if commit == self.commit:
                location = f"{self.archive}/{owner}/{repo}/legacy.tar.gz/{commit}"
                return "tarball", 302, [("Location", location)], b""
            return "tarball", 404, [], b""
        if len(parts) == 5 and "tar.gz" in parts[3] and parts[4] == self.commit:
            return "archive", 200, [], self.archive_bytes
        return "other", 404, [], b""
