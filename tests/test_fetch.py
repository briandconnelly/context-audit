import socket
import traceback
import urllib.error
import urllib.request
from dataclasses import replace

import pytest

from context_audit import fetch
from context_audit.target import Target
from tests.loopback_github import LoopbackGitHub

TARGET = Target("Owner", "Repo", None, None)
RESOLVE_PATH = "/repos/Owner/Repo/commits/HEAD"
LOOPBACK_ENDPOINTS = fetch.Endpoints("http://127.0.0.1:1", "http://127.0.0.1:1")


@pytest.fixture
def github(monkeypatch):
    with LoopbackGitHub() as server:
        create_connection = socket.create_connection

        def connect(address, *args, **kwargs):
            assert address == ("127.0.0.1", int(server.api.rsplit(":", 1)[1]))
            return create_connection(address, *args, **kwargs)

        monkeypatch.setattr(socket, "create_connection", connect)
        yield server, fetch.Endpoints(server.api, server.archive)


@pytest.fixture
def request_urls(monkeypatch):
    urls = []
    original_open = urllib.request.OpenerDirector.open

    def record(opener, request, *args, **kwargs):
        urls.append(request.full_url)
        return original_open(opener, request, *args, **kwargs)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", record)
    return urls


def test_opener_has_exactly_one_handler(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    opener = fetch.build_opener(LOOPBACK_ENDPOINTS)
    assert [type(handler) for handler in vars(opener)["handlers"]] == [urllib.request.HTTPHandler]
    handlers = vars(fetch.build_opener(fetch.GITHUB))["handlers"]
    assert [type(handler) for handler in handlers] == [urllib.request.HTTPSHandler]
    assert handlers[0]._context.check_hostname
    assert handlers[0]._context.verify_mode.name == "CERT_REQUIRED"
    assert any(
        isinstance(handler, urllib.request.ProxyHandler)
        for handler in vars(urllib.request.build_opener())["handlers"]
    )


def test_request_headers_are_exactly_the_expected_set(github, monkeypatch, tmp_path):
    server, endpoints = github
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
        monkeypatch.setenv(name.lower(), "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".netrc").write_text("machine 127.0.0.1 login fixture password synthetic\n")
    server.overrides["tarball"] = {
        "headers": [
            ("Location", f"{server.archive}/Owner/Repo/legacy.tar.gz/{server.commit}"),
            ("Set-Cookie", "fixture=synthetic"),
        ]
    }

    commit = fetch.resolve_commit(TARGET, endpoints)
    with fetch.open_archive(TARGET, commit, endpoints) as archive:
        assert archive.read() == server.archive_bytes

    wire_headers = {
        "host": server.api.removeprefix("http://"),
        "accept-encoding": "identity",
        "connection": "close",
        "user-agent": "context-audit",
    }
    api_headers = {**wire_headers, "x-github-api-version": "2022-11-28"}
    assert [{k.lower(): v for k, v in headers.items()} for _, headers in server.requests] == [
        {**api_headers, "accept": "application/vnd.github.sha"},
        {**api_headers, "accept": "application/vnd.github+json"},
        {**wire_headers, "accept": "application/octet-stream"},
    ]


def test_resolve_returns_sha_and_quotes_ref(github):
    server, endpoints = github
    body = b" \t\r\n\v\f" + server.commit.encode("ascii")
    server.overrides["resolve"] = {"body": body.ljust(fetch.MAX_RESOLVE_BYTES)}
    target = replace(TARGET, ref="feature/release+#1")
    assert fetch.resolve_commit(target, endpoints) == server.commit
    assert [path for path, _ in server.requests] == [
        "/repos/Owner/Repo/commits/feature/release%2B%231"
    ]


def test_resolve_default_ref_is_HEAD(github):  # noqa: N802
    server, endpoints = github
    assert fetch.resolve_commit(TARGET, endpoints) == server.commit
    assert [path for path, _ in server.requests] == [RESOLVE_PATH]


@pytest.mark.parametrize("route", ["resolve", "tarball", "archive"])
@pytest.mark.parametrize(
    ("status", "headers", "expected"),
    [
        (404, [], "not-found"),
        (409, [], "not-found"),
        (422, [], "not-found"),
        (429, [], "rate-limited"),
        (403, [("X-RateLimit-Remaining", "0")], "rate-limited"),
        (403, [("Retry-After", "")], "rate-limited"),
        (403, [("X-RateLimit-Remaining", "1")], "transport-failed"),
        (403, [], "transport-failed"),
        (500, [], "transport-failed"),
        (301, [], "transport-failed"),
    ],
)
def test_status_mapping(github, route, status, headers, expected):
    server, endpoints = github
    server.overrides[route] = {"status": status, "headers": headers}
    with pytest.raises(fetch.FetchError) as exc:
        if route == "resolve":
            fetch.resolve_commit(TARGET, endpoints)
        else:
            fetch.open_archive(TARGET, server.commit, endpoints).close()
    assert exc.value.status == expected


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (b"a" * 40 + b" " * 985, "too-large"),
        (b"A" * 40, "transport-failed"),
        (b"g" * 40, "transport-failed"),
        (b"a" * 39, "transport-failed"),
        (b"\xff" + b"a" * 40, "transport-failed"),
    ],
)
def test_resolve_oversized_or_non_hex_body_fails(github, body, status):
    server, endpoints = github
    server.overrides["resolve"] = {"body": body}
    with pytest.raises(fetch.FetchError) as exc:
        fetch.resolve_commit(TARGET, endpoints)
    assert exc.value.status == status


def test_error_body_is_never_surfaced(github, capsys):
    server, endpoints = github
    marker = "REMOTE-RESPONSE-MARKER"
    server.overrides["resolve"] = {
        "status": 404,
        "headers": [("X-Note", marker)],
        "body": marker.encode("ascii"),
    }
    with pytest.raises(fetch.FetchError) as exc:
        fetch.resolve_commit(TARGET, endpoints)
    assert exc.value.status == "not-found"
    assert marker not in str(exc.value)
    assert marker not in "".join(traceback.format_exception(exc.value))
    assert marker not in str(capsys.readouterr())


def test_archive_follows_one_validated_redirect(github):
    server, endpoints = github
    with fetch.open_archive(TARGET, server.commit, endpoints) as archive:
        assert archive.read(2) == server.archive_bytes[:2]
        assert archive.read() == server.archive_bytes[2:]
        assert archive.read() == b""
    assert [path for path, _ in server.requests] == [
        f"/repos/Owner/Repo/tarball/{server.commit}",
        f"/Owner/Repo/legacy.tar.gz/{server.commit}",
    ]


@pytest.mark.parametrize(
    "case",
    [
        "other-host",
        "other-port",
        "other-scheme",
        "userinfo",
        "query",
        "fragment",
        "percent",
        "backslash",
        "non-ascii",
        "wrong-owner",
        "wrong-repo",
        "wrong-commit",
        "five-components",
        "wrong-format",
        "duplicate-location",
        "missing-location",
        "second-redirect",
        "no-redirect",
    ],
)
def test_archive_redirect_rejections(github, request_urls, case):
    server, endpoints = github
    prefix = f"{server.archive}/Owner/Repo/legacy.tar.gz/"
    location = prefix + server.commit
    invalid_locations = {
        "other-host": location.replace("127.0.0.1", "localhost"),
        "other-port": f"http://127.0.0.1:0/{location.split('/', 3)[3]}",
        "other-scheme": location.replace("http:", "https:"),
        "userinfo": location.replace("127.0.0.1", "user@127.0.0.1"),
        "query": location + "?q=1",
        "fragment": location + "#fragment",
        "percent": location.replace("Owner", "%4Fwner"),
        "backslash": location.replace("/Owner", "\\/Owner"),
        "non-ascii": location.replace("Owner", "Ownér"),
        "wrong-owner": location.replace("Owner", "Other"),
        "wrong-repo": location.replace("Repo", "Other"),
        "wrong-commit": prefix + "b" * 40,
        "five-components": location.replace("/Repo/", "/Repo/extra/"),
        "wrong-format": location.replace("legacy.tar.gz", "zip"),
    }
    headers = [("Location", invalid_locations.get(case, location))]
    if case == "duplicate-location":
        headers *= 2
    if case == "missing-location":
        headers = []
    if case == "second-redirect":
        server.overrides["archive"] = {"status": 302, "headers": headers}
    else:
        server.overrides["tarball"] = {
            "status": 200 if case == "no-redirect" else 302,
            "headers": headers,
        }
    with pytest.raises(fetch.FetchError) as exc:
        fetch.open_archive(TARGET, server.commit, endpoints).close()
    assert exc.value.status == "transport-failed"
    assert len(request_urls) == (2 if case == "second-redirect" else 1)


def test_second_request_is_rebuilt_from_components(github, request_urls):
    server, endpoints = github
    location = f"{server.archive}/owner/REPO/tar.gz/{server.commit}"
    server.overrides["tarball"] = {"headers": [("Location", location)]}
    with fetch.open_archive(TARGET, server.commit, endpoints) as archive:
        assert archive.read() == server.archive_bytes
    assert request_urls[1] == f"{server.archive}/Owner/Repo/tar.gz/{server.commit}"


def test_resolve_is_called_once_per_fetch(github):
    server, endpoints = github
    commit = fetch.resolve_commit(TARGET, endpoints)
    server.overrides["archive"] = {"status": 404}
    with pytest.raises(fetch.FetchError) as exc:
        fetch.open_archive(TARGET, commit, endpoints).close()
    assert exc.value.status == "not-found"
    assert [path for path, _ in server.requests] == [
        RESOLVE_PATH,
        f"/repos/Owner/Repo/tarball/{commit}",
        f"/Owner/Repo/legacy.tar.gz/{commit}",
    ]


@pytest.mark.parametrize("size", [4, 5])
def test_archive_over_cap_raises_too_large(github, monkeypatch, size):
    server, endpoints = github
    monkeypatch.setattr(fetch, "MAX_ARCHIVE_BYTES", 4)
    server.archive_bytes = b"x" * size
    with fetch.open_archive(TARGET, server.commit, endpoints) as archive:
        assert archive.read(2) == b"xx"
        assert archive.read(2) == b"xx"
        if size == 4:
            assert archive.read() == b""
        else:
            with pytest.raises(fetch.FetchError) as exc:
                archive.read()
            assert exc.value.status == "too-large"


@pytest.mark.parametrize("mode", ["direct", "wrapped", "resolve-read", "archive-read"])
def test_connect_timeout_and_body_timeout_are_timeout(request, monkeypatch, mode):
    if mode in {"direct", "wrapped"}:

        def connect(*args, **kwargs):
            if mode == "wrapped":
                raise urllib.error.URLError(TimeoutError())
            raise TimeoutError()

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", connect)
        with pytest.raises(fetch.FetchError) as exc:
            fetch.resolve_commit(TARGET, LOOPBACK_ENDPOINTS)
        assert exc.value.status == "timeout"
        return

    server, endpoints = request.getfixturevalue("github")
    monkeypatch.setattr(fetch, "TIMEOUT_S", 0.1)
    route = "resolve" if mode == "resolve-read" else "archive"
    server.overrides[route] = {"delay": 0.4}
    if mode == "archive-read":
        with (
            fetch.open_archive(TARGET, server.commit, endpoints) as archive,
            pytest.raises(fetch.FetchError) as exc,
        ):
            archive.read()
    else:
        with pytest.raises(fetch.FetchError) as exc:
            fetch.resolve_commit(TARGET, endpoints)
    assert exc.value.status == "timeout"


def test_short_resolve_body_holding_a_full_sha_is_transport_failed(github):
    server, endpoints = github
    server.overrides["resolve"] = {"headers": [("Content-Length", "41")]}
    with pytest.raises(fetch.FetchError) as exc:
        fetch.resolve_commit(TARGET, endpoints)
    assert exc.value.status == "transport-failed"


def test_short_archive_body_is_transport_failed_not_malformed(github):
    server, endpoints = github
    server.overrides["archive"] = {"headers": [("Content-Length", "100")]}
    with fetch.open_archive(TARGET, server.commit, endpoints) as archive:
        assert archive.read(len(server.archive_bytes)) == server.archive_bytes
        assert archive.read(0) == b""
        with pytest.raises(fetch.FetchError) as exc:
            archive.read(1)
    assert exc.value.status == "transport-failed"


def test_connection_refused_is_transport_failed():
    with LoopbackGitHub() as server:
        endpoints = fetch.Endpoints(server.api, server.archive)
    with pytest.raises(fetch.FetchError) as exc:
        fetch.resolve_commit(TARGET, endpoints)
    assert exc.value.status == "transport-failed"


@pytest.mark.parametrize("commit", ["a" * 39, "A" * 40, "a" * 40 + "\n", "HEAD"])
def test_bad_commit_is_value_error(monkeypatch, commit):
    def unexpected_open(*args, **kwargs):
        pytest.fail("Invalid commit reached the opener")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", unexpected_open)
    with pytest.raises(ValueError):
        fetch.open_archive(TARGET, commit, LOOPBACK_ENDPOINTS).close()
