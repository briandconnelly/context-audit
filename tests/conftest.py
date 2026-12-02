import functools

import pytest

from probe.sandbox import network_denial

# The probe refuses to run without a way to deny outbound network traffic (sandbox-exec on
# macOS). Where there is none, tests that launch it are skipped, never run unsandboxed.
needs_network_denial = pytest.mark.skipif(
    network_denial() is None, reason="no network denial available (macOS sandbox-exec)"
)


@pytest.fixture(autouse=True)
def _bounded_ancestors(request, monkeypatch):
    """Keep the inventory's walk up from a project inside tmp_path, so that no test reads
    instruction files from the real temp, home or root directories."""
    from context_audit import inventory

    real = getattr(inventory, "_chain", None)
    if real is None or "tmp_path" not in request.fixturenames:
        return
    tmp = request.getfixturevalue("tmp_path")

    @functools.wraps(real)
    def bounded(project):
        return [d for d in real(project) if d == tmp or tmp in d.parents]

    monkeypatch.setattr(inventory, "_chain", bounded)


@pytest.fixture(autouse=True)
def _no_live_fetch(monkeypatch):
    """Point `vet --url` at a closed loopback port, so no test can reach GitHub by
    forgetting to substitute the stand-in. A test that wants the stand-in passes
    `endpoints` or patches these again."""
    from context_audit import acquire

    monkeypatch.setattr(acquire, "GITHUB_API", "http://127.0.0.1:1")
    monkeypatch.setattr(acquire, "GITHUB_ARCHIVE", "http://127.0.0.1:1")
